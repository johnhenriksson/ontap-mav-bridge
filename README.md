# ontap-mav-bridge

Put NetApp ONTAP **multi-admin verification (MAV)** requests in front of your approvers, with the context they need
to decide: a **Mattermost** card that checks the **GLPI** change ticket named in the request, asks **Wazuh** which host
the command came from, and @mentions the ONTAP approval group. When the request is approved, vetoed or executed, the
card is updated and the outcome is written back to GLPI (a follow-up on the change, or a security incident) and Wazuh.

**The bridge can't approve anything.** It reads ONTAP with a read-only account. Approval happens in System Manager or
the ONTAP CLI, under the approver's own account. If a chat bot can approve, the bot is your second admin.

![Architecture](docs/architecture.png)

Step-by-step guide: **[Two people to destroy data](docs/guide.md)** (also published on LinkedIn).

## What's here

| File | What it is |
|---|---|
| [`ontap-mav-bridge.py`](ontap-mav-bridge.py) | The bridge: polls ONTAP's MAV requests, checks GLPI and Wazuh, posts and updates Mattermost cards, writes back to GLPI. One file, needs `requests`. Outbound connections only. |
| [`bridge.env.example`](bridge.env.example) | All settings, documented |
| [`ontap-mav-bridge.service`](ontap-mav-bridge.service) | systemd unit |
| [`ontap/setup.txt`](ontap/setup.txt) | The ONTAP CLI commands: AD logins, approval group, rules, MAV on, read-only account, audit log forwarding |
| [`wazuh/ontap_decoders.xml`](wazuh/ontap_decoders.xml), [`wazuh/ontap_rules.xml`](wazuh/ontap_rules.xml) | Base ONTAP decoders and rules (EMS + audit log), the same files as in [ontap-soc-integration](https://github.com/johnhenriksson/ontap-soc-integration) |
| [`wazuh/ontap_decoders_mav.xml`](wazuh/ontap_decoders_mav.xml), [`wazuh/ontap_rules_mav.xml`](wazuh/ontap_rules_mav.xml) | MAV rules 100530–100545, incl. level 14 "possible compromised storage admin" |

## Quick start

1. ONTAP: run the commands in [`ontap/setup.txt`](ontap/setup.txt) with your names. Create the rules **before** you enable MAV.
2. Wazuh: syslog `<remote>` on TCP 514, copy the four XML files, restart the manager. A read-only indexer user for the bridge.
3. Mattermost: a bot account, a channel with the bot and the approvers.
4. GLPI (optional): REST API on, an API client for the bridge host, a bridge user with an API token.
5. Bridge: fill in `bridge.env`, start the service, watch `journalctl -u ontap-mav-bridge -f`, run a protected command.

GLPI and Wazuh are optional: without them the card still tells the approvers what is being asked, by whom, and what
the volume has now.

## Tested with

ONTAP 9.19.1 (ONTAP Select), GLPI 11.0.12, Mattermost 12.1 Team Edition, Wazuh 4.14.10, Python 3.12, Windows AD.

## Safety

- Read-only ONTAP account, no listener, no buttons. Request text (snapshot names, comments) is escaped before it goes
  into the card or GLPI.
- Use TLS verification everywhere (`*_VERIFY`), and keep `bridge.env` readable by the service only.
- This is a sample, not a NetApp product. Review it and test it in your environment before relying on it.

## License

MIT
