package daemon

// DemoteCallers makes the control socket treat every caller as an ordinary
// user, the way it treats an agent running under its user's account. Tests
// run as the daemon's own account and would otherwise always be operators.
func (d *Daemon) DemoteCallers() { d.isOperator = func(int) bool { return false } }
