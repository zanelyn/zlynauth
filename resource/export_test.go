package resource

// IntrospectionBackoffCount exposes issuer-retained registrations to lifecycle tests.
func IntrospectionBackoffCount(i *Issuer) int {
	i.introspectionRetry.mu.Lock()
	defer i.introspectionRetry.mu.Unlock()
	return len(i.introspectionRetry.deadlines)
}
