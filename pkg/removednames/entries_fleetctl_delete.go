package removednames

func init() { register(nooctlDeleteEntries...) }

// nooctlDeleteEntries are the nooctl commands removed with nooctl delete.
var nooctlDeleteEntries = []Entry{
	{Kind: KindCommand, Scope: ScopeRequest, Old: "nooctl delete"},
}
