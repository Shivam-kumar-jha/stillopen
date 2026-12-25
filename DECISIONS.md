# Decisions

**Logs, not the live account.** An account shows what exists now, but not who made it. Only the log connects a key on `backup-bot` with the leaked key of `ci-deploy`. Reading files also means that nobody has to give a new tool rights in the middle of an incident.

**Follow credentials, not names or addresses.** Every call in CloudTrail carries the ID of the key that signed it, and every call that hands out a credential carries the ID of the new one. That chain does not depend on the attacker keeping the same address. The console is the exception: it swaps the key of a session, so there the name and the start of the session are compared. In the Invictus recording the start was the time of the issuing event in 70 of 70 cases.

**"Likely" is a separate word.** If the attacker ran a command on a machine, the log shows that they could take its credentials, not that they did. Such sessions are reported, and marked.

**When in doubt, it is not closed.** A wrong "open" costs a look. A wrong "closed" costs the account. So a changed login profile does not count as a new password, a deny with a condition the tool does not know does not count as a block, and an unreadable file means no all-clear.

**No command that could destroy your own things.** If the attacker only touched a machine or function that was there before, the report says what to do in words, and does not print a command that deletes it.

**Names from the log are hostile.** The attacker chose some of them. They are quoted before they go into a command, and control characters are replaced before they go to a terminal.

**An emulator as the judge.** Expected results written by the author of a tool share the mistakes of the author. The emulator checks signatures and policies by its own rules. It has gaps: it does not refuse inactive keys, does not end sessions on time, and does not know `aws:TokenIssueTime`. The tests read the first from its state, and test the other two by hand against the AWS documentation.

**No dependencies.** It should run on whatever machine the logs are on.
