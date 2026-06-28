# 🛡️ DNS Log Analysis using Splunk Enterprise

## 📖 Project Overview

This project demonstrates a hands-on Security Operations Center (SOC) investigation using **Splunk Enterprise** to analyze DNS logs.

The objective was to monitor DNS traffic, identify unusual patterns, investigate failed DNS queries, and build a professional monitoring dashboard using Splunk Search Processing Language (SPL).

This project simulates the workflow of a SOC Analyst by performing log analysis, threat hunting, and documenting investigation findings.

---

# 🎯 Objectives

- Analyze DNS traffic using Splunk
- Investigate DNS response codes
- Identify the most active clients and DNS servers
- Detect abnormal DNS activity
- Analyze TXT records for possible DNS tunneling
- Investigate NXDOMAIN responses
- Build a professional Splunk dashboard
- Practice SOC investigation methodology

---

# 🛠️ Technologies Used

- Splunk Enterprise
- Search Processing Language (SPL)
- Windows
- DNS Log Dataset
- GitHub

---

# 📂 Dataset Information

| Item | Value |
|------|-------|
| Sourcetype | dnslogs1 |
| Index | main |
| Total DNS Events | 422,130 |

---

# 📊 Dashboard

The dashboard provides an overview of DNS activity and includes:

- Total DNS Events
- DNS Queries Over Time
- Top Queried Domains
- Top Source (Client) IP Addresses
- Top Destination (DNS Server) IP Addresses
- DNS Record Types
- DNS Response Codes
- Top TXT Record Domains
- Clients with the Highest NXDOMAIN Responses

> 📸 Add your dashboard screenshot below.

![Dashboard](screenshots/dashboard.png)

---

# 🔍 Investigations Performed

## 1. Total DNS Events

### Query

```spl
index=main sourcetype=dnslogs1
| stats count
```

### Finding

- Total DNS Events: **422,130**

---

## 2. Top Queried Domains

### Query

```spl
index=main sourcetype=dnslogs1
| top fqdn
```

### Findings

- tools.google.com
- www.apple.com
- time.apple.com
- stats.norton.com
- imap.gmail.com

### Analysis

Most DNS requests targeted well-known services, indicating expected user and application activity.

---

## 3. Most Active Client IP Addresses

### Query

```spl
index=main sourcetype=dnslogs1
| top src_ip
```

### Analysis

Identified the clients generating the highest number of DNS requests for further investigation.

---

## 4. Top DNS Servers

### Query

```spl
index=main sourcetype=dnslogs1
| top dst_ip
```

### Analysis

Most DNS traffic was directed to the organization's primary DNS server.

---

## 5. DNS Record Types

### Query

```spl
index=main sourcetype=dnslogs1
| top record
```

### Findings

- A
- AAAA
- TXT
- PTR
- AXFR
- SOA
- NS

### Analysis

The majority of DNS traffic consisted of standard IPv4 and IPv6 lookups.

---

## 6. DNS Response Code Analysis

### Query

```spl
index=main sourcetype=dnslogs1
| rex field=_raw "(?<rcode>NXDOMAIN|NOERROR|REFUSED|SERVFAIL)"
| top rcode
```

### Findings

- NXDOMAIN
- NOERROR
- REFUSED
- SERVFAIL

### Analysis

A large number of NXDOMAIN responses were observed and investigated further to determine whether they indicated malicious activity.

---

## 7. NXDOMAIN Investigation

### Query

```spl
index=main sourcetype=dnslogs1
| rex field=_raw "(?<rcode>NXDOMAIN|NOERROR|REFUSED|SERVFAIL)"
| search rcode=NXDOMAIN
| top fqdn
```

### Analysis

Most failed DNS lookups involved legitimate domains, suggesting normal application behavior rather than malware.

---

## 8. Clients Generating NXDOMAIN Responses

### Query

```spl
index=main sourcetype=dnslogs1
| rex field=_raw "^\S+\s+\S+\s+(?<client_ip>\d+\.\d+\.\d+\.\d+)"
| rex field=_raw "(?<rcode>NXDOMAIN|NOERROR|REFUSED|SERVFAIL)"
| search rcode=NXDOMAIN
| top client_ip
```

### Analysis

The investigation identified the clients responsible for the highest number of failed DNS requests and examined the domains they attempted to resolve.

---

## 9. TXT Record Analysis

### Query

```spl
index=main sourcetype=dnslogs1
record=TXT
| top fqdn
```

### Analysis

Most TXT record requests were directed to Apple and Google domains. No strong indicators of DNS tunneling were observed in this dataset.

---

# 📈 Dashboard Features

✔ Total DNS Events

✔ DNS Queries Over Time

✔ Top Domains

✔ Top Clients

✔ Top DNS Servers

✔ DNS Record Types

✔ DNS Response Codes

✔ NXDOMAIN Investigation

✔ TXT Record Analysis

---

# 📚 Skills Demonstrated

- Splunk Enterprise
- SPL Query Writing
- DNS Log Analysis
- Threat Hunting
- Security Monitoring
- Dashboard Creation
- Log Investigation
- SOC Investigation Workflow

---

# 📸 Screenshots

| Dashboard | Top Domains |
|-----------|-------------|
| ![](screenshots/dashboard.png) | ![](screenshots/top_domains.png) |

| Response Codes | Record Types |
|---------------|--------------|
| ![](screenshots/response_codes.png) | ![](screenshots/record_types.png) |

| NXDOMAIN Analysis | TXT Records |
|------------------|-------------|
| ![](screenshots/nxdomain.png) | ![](screenshots/txt_records.png) |

---

# 🎯 Key Learnings

- Learned how DNS logs are structured.
- Gained experience using Splunk Search Processing Language (SPL).
- Built a professional security dashboard.
- Investigated DNS failures using NXDOMAIN analysis.
- Understood the importance of validating findings before identifying suspicious activity.
- Improved practical SOC investigation skills through hands-on log analysis.

---

# 🚀 Future Improvements

- Integrate Sysmon logs for endpoint correlation.
- Add Windows Event Log analysis.
- Detect brute-force login attempts.
- Build MITRE ATT&CK mapping dashboards.
- Create automated Splunk alerts for suspicious DNS activity.

---

# 👨‍💻 Author

**Darsh Patel**

Aspiring SOC Analyst | Cybersecurity Enthusiast | Splunk Learner

If you have suggestions or feedback, feel free to connect or open an issue in this repository.

⭐ If you found this project useful, consider giving it a star!
