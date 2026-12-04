package image

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"mydocker/internal/domain"
)

const (
	// MediaTypeImageManifest is the only manifest media type accepted by M4A.
	MediaTypeImageManifest = "application/vnd.oci.image.manifest.v1+json"
	// MediaTypeImageConfig is the only image-config media type accepted by M4A.
	MediaTypeImageConfig = "application/vnd.oci.image.config.v1+json"
	// MediaTypeLayerTar identifies an uncompressed OCI filesystem layer.
	MediaTypeLayerTar = "application/vnd.oci.image.layer.v1.tar"
	// MediaTypeLayerGzip identifies a gzip-compressed OCI filesystem layer.
	MediaTypeLayerGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
	// MediaTypeLayerNonDistributableTar identifies an uncompressed non-distributable OCI layer.
	MediaTypeLayerNonDistributableTar = "application/vnd.oci.image.layer.nondistributable.v1.tar"
	// MediaTypeLayerNonDistributableGzip identifies a gzip-compressed non-distributable OCI layer.
	MediaTypeLayerNonDistributableGzip = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
	maximumOCIMetadataBytes            = 4 << 20
)

// Descriptor is the OCI wire descriptor subset required to locate and verify one blob.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *Platform         `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Platform is optional index selection metadata; M4A does not infer a target from it.
type Platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

// Index is the OCI Image Index subset used to select exactly one direct manifest.
type Index struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Manifests     []Descriptor `json:"manifests"`
}

// Manifest is the OCI Image Manifest subset that preserves ordered layer descriptors.
type Manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
}

// Config is the OCI image configuration subset needed by M4A validation and M4B bundle defaults.
type Config struct {
	Architecture string        `json:"architecture"`
	OS           string        `json:"os"`
	RootFS       ConfigRootFS  `json:"rootfs"`
	Process      ConfigProcess `json:"config,omitempty"`
}

// ConfigRootFS carries the ordered uncompressed layer digests asserted by an OCI config.
type ConfigRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

// ConfigProcess retains structured image defaults for the later M4B BundleBuilder.
type ConfigProcess struct {
	Env        []string `json:"Env,omitempty"`
	Entrypoint []string `json:"Entrypoint,omitempty"`
	Cmd        []string `json:"Cmd,omitempty"`
	WorkingDir string   `json:"WorkingDir,omitempty"`
	User       string   `json:"User,omitempty"`
}

// Domain converts a validated OCI descriptor to the persistence-safe domain representation.
func (descriptor Descriptor) Domain() domain.ImageDescriptor {
	return domain.ImageDescriptor{MediaType: descriptor.MediaType, Digest: descriptor.Digest, Size: descriptor.Size}
}

// ValidateManifestDescriptor enforces the direct OCI manifest and SHA-256 subset selected for M4A.
func (descriptor Descriptor) ValidateManifestDescriptor(field string) error {
	if descriptor.MediaType != MediaTypeImageManifest {
		return fmt.Errorf("%s media type %q: %w", field, descriptor.MediaType, ErrUnsupportedMediaType)
	}
	return descriptor.validateContent(field)
}

// ValidateConfigDescriptor enforces the OCI image-config and SHA-256 subset selected for M4A.
func (descriptor Descriptor) ValidateConfigDescriptor(field string) error {
	if descriptor.MediaType != MediaTypeImageConfig {
		return fmt.Errorf("%s media type %q: %w", field, descriptor.MediaType, ErrUnsupportedMediaType)
	}
	return descriptor.validateContent(field)
}

// ValidateLayerDescriptor enforces the tar and tar+gzip OCI layer subset selected for M4A.
func (descriptor Descriptor) ValidateLayerDescriptor(field string) error {
	switch descriptor.MediaType {
	case MediaTypeLayerTar, MediaTypeLayerGzip, MediaTypeLayerNonDistributableTar, MediaTypeLayerNonDistributableGzip:
	default:
		return fmt.Errorf("%s media type %q: %w", field, descriptor.MediaType, ErrUnsupportedMediaType)
	}
	return descriptor.validateContent(field)
}

// validateContent rejects non-SHA256, empty, or negative-size descriptors before a blob path is derived.
func (descriptor Descriptor) validateContent(field string) error {
	if err := domain.ValidateSHA256Digest(field+".digest", descriptor.Digest); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLayout, err)
	}
	if descriptor.Size < 0 {
		return fmt.Errorf("%w: %s size must not be negative", ErrInvalidLayout, field)
	}
	return nil
}

// ParseIndex decodes extension-tolerant OCI JSON while rejecting duplicate keys, invalid UTF-8, and ambiguous trailing values.
func ParseIndex(payload []byte) (Index, error) {
	var index Index
	if err := decodeOCIMetadata(payload, &index); err != nil {
		return Index{}, fmt.Errorf("decode index: %w", err)
	}
	if index.SchemaVersion != 2 || len(index.Manifests) == 0 {
		return Index{}, fmt.Errorf("%w: index must use schemaVersion 2 and contain a manifest", ErrInvalidLayout)
	}
	for position, descriptor := range index.Manifests {
		if err := descriptor.ValidateManifestDescriptor(fmt.Sprintf("index.manifests[%d]", position)); err != nil {
			return Index{}, err
		}
	}
	return index, nil
}

// SelectManifest returns an explicitly requested descriptor or requires the layout to contain exactly one direct manifest.
func SelectManifest(index Index, expectedDigest string) (Descriptor, error) {
	if expectedDigest != "" {
		if err := domain.ValidateSHA256Digest("expected_digest", expectedDigest); err != nil {
			return Descriptor{}, err
		}
		for _, descriptor := range index.Manifests {
			if descriptor.Digest == expectedDigest {
				return descriptor, nil
			}
		}
		return Descriptor{}, fmt.Errorf("%w: expected manifest %s is absent", ErrImageUnavailable, expectedDigest)
	}
	if len(index.Manifests) != 1 {
		return Descriptor{}, fmt.Errorf("%w: manifest digest is required when index contains %d entries", ErrInvalidLayout, len(index.Manifests))
	}
	return index.Manifests[0], nil
}

// ParseManifest decodes and validates one schema-v2 OCI image manifest without reordering its layers.
func ParseManifest(payload []byte) (Manifest, error) {
	var manifest Manifest
	if err := decodeOCIMetadata(payload, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}
	if manifest.SchemaVersion != 2 || len(manifest.Layers) == 0 {
		return Manifest{}, fmt.Errorf("%w: manifest must use schemaVersion 2 and contain at least one layer", ErrInvalidLayout)
	}
	if manifest.MediaType != "" && manifest.MediaType != MediaTypeImageManifest {
		return Manifest{}, fmt.Errorf("manifest media type %q: %w", manifest.MediaType, ErrUnsupportedMediaType)
	}
	if err := manifest.Config.ValidateConfigDescriptor("manifest.config"); err != nil {
		return Manifest{}, err
	}
	for position, descriptor := range manifest.Layers {
		if err := descriptor.ValidateLayerDescriptor(fmt.Sprintf("manifest.layers[%d]", position)); err != nil {
			return Manifest{}, err
		}
	}
	return manifest, nil
}

// ParseConfig decodes an OCI config and verifies that its ordered diff IDs can describe the selected manifest layers.
func ParseConfig(payload []byte, layerCount int) (Config, error) {
	var config Config
	if err := decodeOCIMetadata(payload, &config); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if config.OS != "linux" || strings.TrimSpace(config.Architecture) == "" || config.RootFS.Type != "layers" || len(config.RootFS.DiffIDs) != layerCount {
		return Config{}, fmt.Errorf("%w: config must describe a linux layers rootfs with one diff ID per layer", ErrInvalidLayout)
	}
	for position, digest := range config.RootFS.DiffIDs {
		if err := domain.ValidateSHA256Digest(fmt.Sprintf("config.rootfs.diff_ids[%d]", position), digest); err != nil {
			return Config{}, fmt.Errorf("%w: %v", ErrInvalidLayout, err)
		}
	}
	if err := validateConfigProcess(config.Process); err != nil {
		return Config{}, err
	}
	return config, nil
}

// validateConfigProcess bounds persisted defaults and rejects NUL-bearing argv/environment text before M4B can consume it.
func validateConfigProcess(process ConfigProcess) error {
	for field, values := range map[string][]string{"Env": process.Env, "Entrypoint": process.Entrypoint, "Cmd": process.Cmd} {
		if len(values) > 4096 {
			return fmt.Errorf("%w: config %s contains too many values", ErrInvalidLayout, field)
		}
		for _, value := range values {
			if strings.ContainsRune(value, '\x00') {
				return fmt.Errorf("%w: config %s contains NUL", ErrInvalidLayout, field)
			}
		}
	}
	if strings.ContainsRune(process.WorkingDir, '\x00') || strings.ContainsRune(process.User, '\x00') {
		return fmt.Errorf("%w: config process defaults contain NUL", ErrInvalidLayout)
	}
	return nil
}

// decodeOCIMetadata permits OCI extension fields while rejecting duplicate keys, invalid UTF-8, oversized documents, and trailing JSON values.
func decodeOCIMetadata(payload []byte, destination any) error {
	if len(payload) > maximumOCIMetadataBytes {
		return fmt.Errorf("%w: OCI JSON exceeds %d bytes", ErrInvalidLayout, maximumOCIMetadataBytes)
	}
	if !utf8.Valid(payload) {
		return fmt.Errorf("%w: OCI JSON is not valid UTF-8", ErrInvalidLayout)
	}
	if err := validateJSONShape(payload); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLayout, err)
	}
	if err := json.Unmarshal(payload, destination); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLayout, err)
	}
	return nil
}

// validateJSONShape walks every object to reject duplicate keys and confirms that exactly one complete JSON value exists.
func validateJSONShape(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := scanJSONValue(decoder); err != nil {
		return err
	}
	if token, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON token %v", token)
		}
		return err
	}
	return nil
}

// scanJSONValue recursively consumes one JSON value and rejects duplicate decoded member names at every object depth.
func scanJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("object has an invalid closing delimiter")
		}
		return nil
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("array has an invalid closing delimiter")
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}
