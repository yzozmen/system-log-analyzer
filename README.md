# System Log Analyzer (MVP)

A lightweight Python tool that parses Linux authentication logs, classifies security-related events, summarizes activity by IP address, and raises simple threshold-based alerts.

## Features
- Reads a log file line-by-line
- Classifies events:
  - FAILED_LOGIN (Failed password)
  - SUCCESS_LOGIN (Accepted password)
  - INVALID_USER (Invalid user)
- Extracts source IP addresses and builds IP → event summary
- Shows top failed login IPs
- Triggers an alert if failed logins from an IP exceed a threshold

## Requirements
- Python 3.10+ (recommended)

## Project Structure
system-log-analyzer/
├── main.py
├── logs/
│   └── auth.log
└── README.md

## Usage
Run with default settings:
```bash
python main.py
python main.py --file logs/auth.log --threshold 3

#Example Output
Event dağılımı:
- FAILED_LOGIN: 5
- SUCCESS_LOGIN: 1

IP bazlı event özeti:
- 10.0.0.5
   SUCCESS_LOGIN: 1
- 192.168.1.10
   FAILED_LOGIN: 2
- 203.0.113.55
   FAILED_LOGIN: 3

Top Failed Login IPs:
- 203.0.113.55: 3
- 192.168.1.10: 2

🚨 ALARM (>= 3 failed): 203.0.113.55

## How it Works?
1. Reads log entries line by line
2. Classifies each detail according to security criteria
3. Extracts IP addresses
4. Generates IP-based and general statistics
5. Generates an alarm if a defined threshold is exceeded

## Purpose of Use
This project was developed for the following purposes:
- Detecting brute-force (password guessing) attacks
- Identifying suspicious IP addresses
- Analyzing login attempts on Linux systems
