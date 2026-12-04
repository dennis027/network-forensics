"""The MITRE ATT&CK (Enterprise) techniques our rules map to, with tactic and name."""

TECHNIQUES = {
    "T1046": ("Discovery", "Network Service Discovery"),
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1071.001": ("Command and Control", "Application Layer Protocol: Web Protocols"),
    "T1071.004": ("Command and Control", "Application Layer Protocol: DNS"),
    "T1048": ("Exfiltration", "Exfiltration Over Alternative Protocol"),
    "T1048.003": ("Exfiltration", "Exfiltration Over Unencrypted Non-C2 Protocol"),
    "T1041": ("Exfiltration", "Exfiltration Over C2 Channel"),
    "T1568.002": ("Command and Control", "Dynamic Resolution: Domain Generation Algorithms"),
    "T1572": ("Command and Control", "Protocol Tunneling"),
    "T1573": ("Command and Control", "Encrypted Channel"),
    "T1573.002": ("Command and Control", "Encrypted Channel: Asymmetric Cryptography"),
    "T1110": ("Credential Access", "Brute Force"),
    "T1110.001": ("Credential Access", "Brute Force: Password Guessing"),
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1059.001": ("Execution", "Command and Scripting Interpreter: PowerShell"),
    "T1021.004": ("Lateral Movement", "Remote Services: SSH"),
    "T1595": ("Reconnaissance", "Active Scanning"),
}


def describe(technique_id: str) -> dict:
    tactic, name = TECHNIQUES.get(technique_id, ("", ""))
    base = technique_id.replace(".", "/")
    return {"id": technique_id, "name": name or technique_id, "tactic": tactic,
            "url": f"https://attack.mitre.org/techniques/{base}/"}
