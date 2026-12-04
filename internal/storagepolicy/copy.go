package storagepolicy

// CloneLimits preserves omission and copies an explicit pair across domain/API
// boundaries; the result does not alias mutable caller intent.
func CloneLimits(limits *Limits) *Limits {
	if limits == nil {
		return nil
	}
	value := *limits
	return &value
}

// ClonePolicy preserves historical omission and copies all effective semantics.
func ClonePolicy(policy *Policy) *Policy {
	if policy == nil {
		return nil
	}
	value := *policy
	return &value
}
