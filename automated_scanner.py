import subprocess
import re
import sys

# Config 

NMAP_COMMAND = ["nmap", "-sV", "-O", "-T4"] 

def run_nmap_scan(target_ip: str) -> dict:

    print(f"Starting Nmap scan on {target_ip}...")
    command = NMAP_COMMAND + [target_ip]
    
    try:
        result = subprocess.run(
            command, 
            capture_output=True, 
            text=True, 
            check=True, 
            timeout=300
        )
        scan_output = result.stdout
        return parse_nmap_output(scan_output)
    except Exception as e:
        return {"error": str(e)}


def parse_nmap_output(output: str) -> dict:
    # Function body remains the same as in basic_scanner.py
    # (Parses open ports, services, and OS details)
    # ... (omitted for brevity)

    results = { "ports": [], "os_guess": "Unknown", "raw_output": output }
    service_regex = re.compile(r"(\d+)/tcp\s+(open|filtered|closed)\s+(\w+)\s+(.*)")
    os_regex = re.compile(r"OS details: (.*)")

    for line in output.splitlines():
        match = service_regex.search(line)
        if match and match.groups()[1] == 'open':
            port, _, service, version = match.groups()
            results["ports"].append({
                "port": int(port),
                "state": "open",
                "service": service,
                "version": version.strip()
            })
        os_match = os_regex.search(line)
        if os_match:
            results["os_guess"] = os_match.group(1).strip()
    return results

# Vulnerability Lookup

# local database of known vulnerabilities
# Key: (Service Name, Vulnerable Version)
# Value: (CVE ID, Risk Level, Details)
VULN_DB = {
    ("vsftpd", "2.3.4"): ("CVE-2011-0762", "CRITICAL", "Remote Command Execution (Backdoor)"),
    ("apache", "2.2.14"): ("CVE-2010-0408", "HIGH", "Denial of Service (DoS) vulnerability"),
    ("bind", "9.4.2"): ("CVE-2009-0025", "MEDIUM", "DNS Server Cache Poisoning"),
    ("mysql", "5.0.51"): ("CVE-2008-7247", "HIGH", "Remote buffer overflow vulnerability")
}

def check_for_vulnerabilities(service_data: dict):
    """
    Checks the service version against the local VULN_DB.
    """
    vulnerabilities = []
    
    # We iterate through all open ports identified by Nmap
    for port_data in service_data["ports"]:
        service = port_data["service"].lower()
        version = port_data["version"].split()[0] # Take only the first part of the version string
        
        # Check against the local database
        for (vuln_service, vuln_version), (cve_id, risk, details) in VULN_DB.items():
            
            # Simple direct version match for demonstration
            if service == vuln_service and version == vuln_version:
                vulnerabilities.append({
                    "port": port_data["port"],
                    "service": service,
                    "version": version,
                    "cve": cve_id,
                    "risk": risk,
                    "details": details
                })
                
    return vulnerabilities


# --- Main Execution ---

if __name__ == "__main__":
    TEST_TARGET_IP = "192.168.1.100" 
    if len(sys.argv) > 1:
        TEST_TARGET_IP = sys.argv[1]
        
    # Phase 1: Run Nmap and Parse Output
    scan_results = run_nmap_scan(TEST_TARGET_IP)
    
    if scan_results.get("error"):
        print("\nScan failed.")
        sys.exit(1)
        
    # Phase 2: Check for Vulnerabilities
    print("\n Checking services against known vulnerabilities...")
    vulnerabilities_found = check_for_vulnerabilities(scan_results)
    
    # --- Report Generation ---
    print("\n=================================")
    print(f"REPORT: Automated Vulnerability Scan for {TEST_TARGET_IP}")
    print("=================================")
    
    print("\n--- Summary of Findings ---")
    
    if vulnerabilities_found:
        print(f" **{len(vulnerabilities_found)} Vulnerabilities Found!** ")
        
        for vuln in vulnerabilities_found:
            print(f"\n[RISK: {vuln['risk']} on Port {vuln['port']}]")
            print(f"Service: {vuln['service']} (v{vuln['version']})")
            print(f"CVE ID: {vuln['cve']}")
            print(f"Description: {vuln['details']}")
            print("-" * 20)
    else:
        print("No immediate high-profile vulnerabilities found in local database.")
        
    print("\n--- Full Service Inventory ---")
    for port_data in scan_results["ports"]:
        print(f"Port {port_data['port']}/{port_data['state']}: {port_data['service']} (v{port_data['version']})")
        
