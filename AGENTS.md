# Reviewing lock

Read the [network threat model](ARCHITECTURE.md#network-threat-model) before assessing root access. The [sandbox threat model](ARCHITECTURE.md#sandbox-threat-model) covers ordinary users' programs separately.

- **Evaluate the network guard against Goal 2.** Report failures to enforce the selected policy after a process gains root, changes in grant scope caused by a UID change alone, and unauthorized direct changes to the firewall or its enforcement.
- **Separate requirements from evidence.** Check the [lab results](guard/VALIDATION.md) and [release gates](guard/ACCEPTANCE.md). Identify any missing evidence for Goal 2, including protection of the boot path, verifier, service manager and owner socket.
- **Treat Goal 1 as an open research question.** The maintainer will study its feasibility and has not decided whether to adopt it. Describe risks specific to Goal 1 as scope limitations. For any related defect, name the Goal 2 requirement it violates.
