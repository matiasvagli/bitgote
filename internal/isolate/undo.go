package isolate

// UndoPlan returns the commands that take back what Plan set up, in the order
// to run them. The home stays closed, and the vault and the state stay where
// they are: those are the human's to decide. The port is not used.
//
// Each line can run again after a run that stopped halfway: what is already
// gone is skipped, not an error.
func UndoPlan(cfg Config) ([]Step, error) {
	if err := cfg.validateTargets(); err != nil {
		return nil, err
	}
	steps := []Step{
		// First, so nobody can launch the agent while the rest goes away.
		{ID: StepSudoers, Lines: []string{"sudo rm -f " + sudoersFile + " " + sudoersStage}},
		// The account expires first: cron and at check it through PAM, and start
		// nothing new as the agent while its files are handed back. Then it is
		// killed until nothing is left, because one pass misses what forks during
		// it. pkill fails when nothing runs, and that ends the loop.
		{ID: StepStop, Lines: []string{
			"if id -u " + AgentUser + " >/dev/null 2>&1; then",
			"\tsudo usermod --expiredate 1 " + AgentUser,
			"\tsudo crontab -r -u " + AgentUser + " 2>/dev/null || true",
			"fi",
			"while sudo pkill -KILL -u " + AgentUser + "; do sleep 1; done",
		}},
	}
	// Before the user goes: find and setfacl name it, and fail once it is gone.
	for _, ws := range cfg.Workspaces {
		steps = append(steps, Step{ID: StepWorkspace, Subject: ws, Lines: undoWorkspace(cfg.Human, ws)})
	}
	// The firewall last: whatever of the agent's still runs has no way out until
	// the user is gone. The rule holds its UID, not its name.
	return append(steps,
		Step{ID: StepShareDir, Lines: []string{"sudo rm -rf -- " + ShareDir}},
		Step{ID: StepUser, Lines: []string{
			"if id -u " + AgentUser + " >/dev/null 2>&1; then sudo userdel --remove " + AgentUser + "; fi",
			// userdel leaves the group where USERGROUPS_ENAB is off.
			"if getent group " + AgentUser + " >/dev/null; then sudo groupdel " + AgentUser + "; fi",
		}},
		Step{ID: StepFirewall, Lines: []string{
			"if [ -e " + unitFile + " ]; then sudo systemctl disable --now " + unitName + "; fi",
			"sudo rm -f " + unitFile + " " + nftFile,
			"sudo systemctl daemon-reload",
			// Stopping a oneshot unit runs nothing: the table stays loaded.
			"if sudo nft list table inet bitgote >/dev/null 2>&1; then sudo nft delete table inet bitgote; fi",
		}},
	), nil
}

// undoWorkspace gives the agent's files to the human, before its UID is freed
// for the next user to inherit them, and takes the ACLs back. The agent made
// those files, links included, and a link it planted must not hand the human
// what it points to: chown -h does not follow the last one, -xdev keeps find on
// the workspace's file system, and -execdir runs chown in the directory find
// already holds, with ./name. With -exec, chown would resolve the whole path
// again, and a directory swapped for a link to /etc on the way would take it
// there. The default ACL goes whole (-k): what is left of it after -x would
// still override the umask.
func undoWorkspace(human Account, ws string) []string {
	lines := []string{
		"if id -u " + AgentUser + " >/dev/null 2>&1; then",
		"\tsudo find " + quote(ws) + " -xdev -user " + AgentUser + " -execdir chown -h " + quote(human.Name) + ": {} +",
		"\tsetfacl -R -x " + quote("u:"+AgentUser+",u:"+human.Name) + " " + quote(ws),
	}
	if Within(human.Home, ws) {
		lines = append(lines, "\tsetfacl -x "+quote("u:"+AgentUser)+" "+pathTo(human.Home, ws))
	}
	return append(lines, "fi", "setfacl -R -k "+quote(ws))
}
