<h1>Home SOC in Azure: Brute-Force Detection with Microsoft Sentinel</h1>

<h2>Description</h2>
I built a small security operations center (SOC) in Microsoft Azure for my Cyber Attack and Defend course (IS 4543, UTSA, Fall 2025). I deployed a Windows 10 VM, sent its security logs to Microsoft Sentinel, attacked it with an RDP brute-force attack from Kali Linux, and wrote a KQL analytics rule that turns repeated failed logins into a high-severity Sentinel incident. Because the VM had a public IP, it also drew real brute-force attempts from the internet, which the same logs captured.

<h2>Languages and Utilities Used</h2>

- <b>Microsoft Azure</b> (resource groups, virtual networks, virtual machines, snapshots)
- <b>Microsoft Sentinel</b> and <b>Log Analytics</b>
- <b>KQL</b> (Kusto Query Language)
- <b>Hydra</b> with the <b>rockyou.txt</b> wordlist

<h2>Environments Used</h2>

- <b>Windows 10</b> (Azure VM, target)
- <b>Kali Linux</b> (VMware Workstation, attacker)

<h2>Key Skills Demonstrated</h2>

- <b>Cloud infrastructure:</b> building an isolated lab in Azure with a resource group, VNet and VM
- <b>SIEM log collection:</b> forwarding Windows Security events to a Log Analytics workspace (`law-home-soc`) for Sentinel
- <b>Attack simulation:</b> RDP password brute force with Hydra
- <b>Threat detection engineering:</b> writing a KQL query for Windows Event ID 4625 and turning it into a scheduled analytics rule
- <b>Incident triage:</b> reviewing the resulting incident in Sentinel

<h2>Key Takeaways</h2>

- <b>Exposed services get attacked fast.</b> Leaving RDP open to the internet brought in failed logins against common usernames (ADMINISTRATOR, VIEWADMIN, MIKE, SHARE and others) from people who were not me.
- <b>Event ID 4625 is the core brute-force signal</b> on Windows: every failed logon, mine and the internet's, showed up as 4625 in Sentinel.
- <b>One query, one rule, one incident.</b> My rule caught 1,372 failed logons against a single account and raised a high-severity incident.
- <b>KQL is close to SQL</b> but adds operators like `summarize`, `extend` and `project`, which I learned from Microsoft's KQL documentation.

<h2>Lab Architecture</h2>

| Component | Details |
|---|---|
| Resource group | `Home-SOC_LAB` (Azure for Students subscription) |
| Virtual network | `Home-SOC_VNet`, subnet 10.0.0.0/24 |
| Target | Windows 10 VM, Standard B1s, RDP (3389) open to the internet |
| SIEM | Microsoft Sentinel on Log Analytics workspace `law-home-soc` |
| Attacker | Kali Linux VM in VMware Workstation on my own machine |

<h2>Lab Walkthrough</h2>

<h3>Milestone 1: Build the lab environment</h3>

I created a resource group to hold every resource for the lab, so it could be managed and deleted as one unit.

<p align="center"><img width="650" alt="Resource group" src="images/01-resource-group.png" /><br />Figure 1: Creating the resource group</p>

Next I created a virtual network so the lab's VMs communicate over a private network.

<p align="center"><img width="650" alt="Virtual network" src="images/02-virtual-network.png" /><br />Figure 2: Creating the virtual network</p>

Then I deployed the Windows 10 VM into that network, with RDP allowed inbound.

<p align="center"><img width="420" alt="Windows VM" src="images/03-windows-vm.png" /><br />Figure 3: Windows 10 VM settings</p>

<h3>Milestone 2: Collect logs in Sentinel</h3>

I connected the VM to a Log Analytics workspace with Microsoft Sentinel enabled, so Windows Security events land in the `SecurityEvent` table where they can be queried.

<h3>Milestone 3: Simulate a brute-force attack</h3>

Before attacking, I took a snapshot of the VM's disk named `Known-Safe`, so I could roll back if anything went wrong.

<p align="center"><img width="600" alt="Snapshot" src="images/04-known-safe-snapshot.png" /><br />Figure 4: Known-safe snapshot</p>

From Kali, I launched Hydra, a fast login cracker that supports RDP, SSH, FTP, HTTP and more, and unzipped the `rockyou.txt` wordlist of commonly used passwords.

<p align="center"><img width="600" alt="Launch Hydra" src="images/05-launch-hydra.png" /><br />Figure 5: Launching Hydra in Kali</p>
<p align="center"><img width="600" alt="rockyou wordlist" src="images/06-rockyou-wordlist.png" /><br />Figure 6: Unzipping rockyou.txt</p>

I used the Hydra wizard to target RDP on port 3389 at the VM's public IP, with one username and the rockyou wordlist. This is equivalent to:

```bash
hydra -l <username> -P /usr/share/wordlists/rockyou.txt rdp://<VM public IP>:3389
```

<p align="center"><img width="600" alt="Hydra wizard" src="images/07-hydra-wizard.png" /><br />Figure 7: Hydra wizard settings</p>

Each attempt appeared in Sentinel as Event ID 4625, "An account failed to log on."

<p align="center"><img width="650" alt="Hydra failed logons" src="images/08-hydra-failed-logons.png" /><br />Figure 8: Failed logons from my Hydra attack</p>

While reviewing the logs I also found failed logons against usernames I never created. Because the VM had a public IP with RDP open, real attackers on the internet were already guessing passwords.

<p align="center"><img width="650" alt="Internet failed logons" src="images/09-internet-failed-logons.png" /><br />Figure 9: Brute-force attempts from the internet</p>

<h3>Milestone 4: Detect the attack with KQL and a Sentinel rule</h3>

I wrote a KQL query ([`queries/multiple-failed-logins.kql`](queries/multiple-failed-logins.kql)) that finds accounts with 5 or more failed logons:

```kql
SecurityEvent
| where EventID == 4625
| where AccountType == "User"
| summarize FailedAttempts = count(),
    TimeGenerated = max(TimeGenerated),
    Computer = any(Computer),
    EventID = any(EventID),
    IpAddress = any(IpAddress)
    by Account
| where FailedAttempts >= 5
| extend Activity = "Multiple Failed Login Attempts"
| project TimeGenerated, Account, Computer, EventID, Activity, FailedAttempts, AttackerIP = IpAddress
```

- `where` keeps only failed logons (4625) for user accounts
- `summarize ... by Account` counts failures per account and keeps the latest time, computer and source IP
- `where FailedAttempts >= 5` keeps only accounts over the threshold
- `extend` and `project` label the result and show only the useful columns

The query found 1,372 failed logons against one account on Win10VM.

<p align="center"><img width="750" alt="KQL query" src="images/10-kql-failed-logins.png" /><br />Figure 10: KQL query and result</p>

I turned the query into a scheduled analytics rule, "Multiple Failed Login Attempts," with high severity. It runs every 10 minutes over the last 30 minutes of data and creates an alert whenever the query returns a result.

<p align="center"><img width="600" alt="Rule general" src="images/11-analytics-rule-general.png" /><br />Figure 11: Analytics rule details</p>
<p align="center"><img width="600" alt="Rule logic" src="images/12-analytics-rule-logic.png" /><br />Figure 12: Rule logic and scheduling</p>

When the rule fired, Sentinel opened a high-severity incident.

<p align="center"><img width="750" alt="Sentinel incident" src="images/13-sentinel-incident.png" /><br />Figure 13: The resulting Sentinel incident</p>

<h2>How I Would Defend the VM</h2>

- Remove RDP from the internet: use Azure Bastion, a VPN or just-in-time VM access instead of a public RDP port
- Restrict the network security group to known source IPs
- Enforce strong passwords, account lockout and MFA
- Add an automated response (a Sentinel playbook) that blocks the attacking IP or emails the analyst

<h2>What I Would Improve Next</h2>

- Summarize by source IP as well as account (`by Account, IpAddress`), so each attacker is listed separately instead of one sample IP per account
- Map the Account and IP entities and tag the rule with MITRE ATT&CK T1110 (Brute Force)
- Build the planned Sentinel workbook: top attacker IPs, attacks over time and a world map of attack sources
- Add Linux SSH and web attack detections
