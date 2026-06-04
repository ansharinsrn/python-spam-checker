# spam-check

Check IPs against 55+ DNS blacklists (DNSBL/RBL) and send Telegram alerts.

## Tools

| Script | Purpose |
|--------|---------|
| `check_spam.py` | One-shot CLI check |
| `monitor.py` | Periodic check with Telegram reporting |

## Quick Start

```bash
# Single IP
python check_spam.py 1.2.3.4

# CIDR range
python check_spam.py 192.168.1.0/24

# Dash range
python check_spam.py 10.0.0.1-10

# Multiple targets, show only listed
python check_spam.py 1.2.3.4 5.6.7.8 --listed-only

# Custom blacklists only
python check_spam.py 1.2.3.4 --blacklists zen.spamhaus.org bl.spamcop.net

# More parallel workers (default: 10)
python check_spam.py 192.168.1.0/24 --workers 20
```

## Monitor (Telegram)

1. Copy `config.ini` and fill in your Telegram `bot_token` and `chat_id`.
2. Add IPs/ranges to `ip_list.txt` (one per line, `#` for comments).
3. Run:

```bash
python monitor.py
```

Schedule with cron for periodic checks:

```cron
0 * * * * cd /path/to/spam && python monitor.py
```

### config.ini

```ini
[telegram]
bot_token = YOUR_BOT_TOKEN
chat_id   = YOUR_CHAT_ID

[monitor]
interval_minutes = 60   # unused by monitor.py directly; use cron
workers = 10
report_mode = listed_only  # or: all
ip_list_file = ip_list.txt
```

`report_mode = listed_only` skips the Telegram message when all IPs are clean.

## ip_list.txt format

```
# Comments ignored
1.2.3.4
192.168.1.0/24
10.0.0.1-10
```

## Blacklists

55 lists checked by default, including Spamhaus ZEN, SpamCop, Barracuda, SORBS, UCEProtect (L1/L2/L3), DroneBL, Abuse.ch, and others.

## Exit Codes (`check_spam.py`)

| Code | Meaning |
|------|---------|
| `0` | All IPs clean |
| `1` | One or more IPs listed |
