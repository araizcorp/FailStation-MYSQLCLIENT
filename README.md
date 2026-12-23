# FailStation — MYSQLCLIENT

![Category](https://img.shields.io/badge/RESEARCH-FAILSTATION-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/FailStation-MYSQLCLIENT?style=for-the-badge&color=gold)](https://github.com/araizcorp/FailStation-MYSQLCLIENT/stargazers)


**Repository:** `FailStation-MYSQLCLIENT`

Minimal MySQL/MariaDB client in pure Python (no pip, no native client needed) for
targets where nothing is installed. Implements the initial handshake and
`mysql_native_password` (SHA1) authentication, sends text queries from stdin, and
prints result sets as pipe-separated rows.

```bash
python3 mysql_client.py << 'EOF'
SELECT user, host, plugin FROM mysql.user;
SHOW GRANTS FOR 'leaderboard'@'%';
EOF
```

Adjust `HOST`, `PORT`, `USER` and `PASS` at the top of the script. Note: some
installations only accept connections from container networks, in which case the server
returns Access denied regardless of credentials. For authorised testing only.

## Evidence

![credentials that motivated the client](evidencias/07-creds-db-environ.png)

---
Part of [AraizCorp](https://github.com/araizcorp) security research — if the tool worked for you, leave a star on the corresponding repo.

---

> ⭐ **If this tool helped you, please leave a Star on [FailStation-MYSQLCLIENT](https://github.com/araizcorp/FailStation-MYSQLCLIENT)!**
