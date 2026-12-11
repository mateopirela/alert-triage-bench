# Twenty alerts for a person to judge

The labels of this benchmark were written and checked by an AI, and no security analyst has reviewed them.
This page is for one to start. For each alert decide whether an attacker caused it (**attack**) or
ordinary activity did (**benign**), and write down anything that makes you unsure.

Please judge before looking at `data/bench/test.jsonl`, which has the labels. Then open an issue with your
20 answers, for example `test-041: benign, not sure`. Disagreements are the useful part.

The companies are simulated. In each one the attacker came in through the company VPN, whose address
normal staff also use.

## 1. test-083

- **Time:** 2022-01-29 14:38:59 UTC
- **Detector and rule:** aminer, aminer:7: AMiner: New characters in Apache Access request.
- **Host:** 192.168.188.179, file `/var/log/apache2/intranet-access.log`

```
172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-config.php~ HTTP/1.1" 404 146 "https://intranet.thomasmurray.shaw.info" "WPScan v3.8.20 (https://wpscan.com/wordpress-security-scanner)"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 4796 | Web server 400 error code. | 192.168.188.179 | 14:38:52 to 14:39:26 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-content/themes/u-design/ HTTP/1.1" 404 146 "https://intranet.thomasmurray.shaw.info" "WPScan...` |
| 731 | AMiner: New request method in Apache Access log. | 192.168.188.179 | 14:38:52 to 14:39:04 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-content/themes/twentyfifteen/ HTTP/1.1" 404 146 "https://intranet.thomasmurray.shaw.info" "W...` |
| 368 | Multiple web server 400 error codes from same source ip. | 192.168.188.179 | 14:38:58 to 14:39:26 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-content/themes/urbancity/ HTTP/1.1" 404 146 "https://intranet.thomasmurray.shaw.info" "WPSca...` |
| 30 | AMiner: New characters in Apache Access request. | 192.168.188.179 | 14:38:59 to 14:39:20 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-config-sample.php~ HTTP/1.1" 404 146 "https://intranet.thomasmurray.shaw.info" "WPScan v3.8....` |
| 17 | AMiner: New status code in Apache Access log. | 192.168.188.179 | 14:38:53 to 14:39:26 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-config-sample.php HTTP/1.1" 500 265 "https://intranet.thomasmurray.shaw.info" "WPScan v3.8.2...` |
| 12 | Suspicious URL access. | 192.168.188.179 | 14:38:59 to 14:39:23 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /.wp-config.php.swp HTTP/1.1" 404 146 "https://intranet.thomasmurray.shaw.info" "WPScan v3.8.20 ...` |
| 2 | Web server 500 error code (Internal Error). | 192.168.188.179 | 14:38:56 to 14:38:59 | `172.24.249.224 - - [29/Jan/2022:14:38:59 +0000] "HEAD /wp-config-sample.php HTTP/1.1" 500 265 "https://intranet.thomasmurray.shaw.info" "WPScan v3.8.2...` |
| 33 | AMiner: New event type. | 192.168.188.179 | 14:38:53 to 14:39:26 | `[Sat Jan 29 14:38:59.306481 2022] [negotiation:error] [pid 28108] [client 172.24.249.224:57764] AH00687: Negotiation: discovered file(s) matching requ...` |
| 1 | Apache: Attempt to access forbidden directory index. | 192.168.188.179 | 14:38:53 to 14:38:53 | `[Sat Jan 29 14:38:53.749892 2022] [autoindex:error] [pid 28261] [client 172.24.249.224:57758] AH01276: Cannot serve directory /var/www/intranet.thomas...` |
| 2 | Common web attack. | 192.168.188.179 | 14:39:14 to 14:39:21 | `172.24.249.224 - - [29/Jan/2022:14:39:14 +0000] "GET /_mem_bin HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |

Your verdict: ______  Why: ______

## 2. test-251

- **Time:** 2022-01-18 12:17:43 UTC
- **Detector and rule:** wazuh, wazuh:31101: Web server 400 error code.
- **Severity level:** 5 (Wazuh scale, 0 to 15)
- **Host:** 172.17.129.140, file `/var/log/apache2/other_vhosts_access.log`

```
cloud.dmz.price.fox.org:443 172.17.130.196 - - [18/Jan/2022:12:17:43 +0000] "POST /sdk HTTP/1.1" 404 3555 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 4 | Web server 400 error code. | 172.17.129.140 | 12:17:43 to 12:17:43 | `cloud.dmz.price.fox.org:80 172.17.130.196 - - [18/Jan/2022:12:17:43 +0000] "GET /HNAP1 HTTP/1.1" 404 649 "-" "Mozilla/5.0 (compatible; Nmap Scripting ...` |
| 1 | Multiple web server 400 error codes from same source ip. | 172.17.129.140 | 12:17:43 to 12:17:43 | `cloud.dmz.price.fox.org:80 172.17.130.196 - - [18/Jan/2022:12:17:43 +0000] "GET /nmaplowercheck1642508263 HTTP/1.1" 404 649 "-" "Mozilla/5.0 (compatib...` |
| 3 | Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed: ET SCAN Possible Nmap User-Ag... | 172.17.129.140 | 12:17:43 to 12:17:43 | `` |
| 1 | Multiple IDS alerts for same id.: ET SCAN Possible Nmap User-Agent Observed | 172.17.129.140 | 12:17:43 to 12:17:43 | `01/18/2022-12:17:43.716839  [**] [1:2024364:4] ET SCAN Possible Nmap User-Agent Observed [**] [Classification: Web Application Attack] [Priority: 1] {...` |
| 2 | IDS event.: ET SCAN Possible Nmap User-Agent Observed | 172.17.129.140 | 12:17:43 to 12:17:43 | `01/18/2022-12:17:43.717376  [**] [1:2024364:4] ET SCAN Possible Nmap User-Agent Observed [**] [Classification: Web Application Attack] [Priority: 1] {...` |
| 1 | AMiner: New event type. | 172.17.129.140 | 12:17:31 to 12:17:31 | `Jan 18 12:17:31 cloud-share sshd[5799]: Did not receive identification string from 172.17.130.196 port 37394` |
| 1 | sshd: insecure connection attempt (scan). | 172.17.129.140 | 12:17:31 to 12:17:31 | `Jan 18 12:17:31 cloud-share sshd[5799]: Did not receive identification string from 172.17.130.196 port 37394` |
| 86442 | Web server 400 error code. | 10.35.35.206 | 12:17:43 to 12:22:43 | `172.17.130.196 - - [18/Jan/2022:12:17:43 +0000] "GET /nmaplowercheck1642508263 HTTP/1.1" 404 360 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; ...` |
| 9 | Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed: ET SCAN Possible Nmap User-Ag... | 172.17.130.196 | 12:17:29 to 12:17:43 | `` |
| 8 | IDS event.: ET SCAN Possible Nmap User-Agent Observed | 172.17.130.196 | 12:17:29 to 12:17:43 | `01/18/2022-12:17:43.717223  [**] [1:2024364:4] ET SCAN Possible Nmap User-Agent Observed [**] [Classification: Web Application Attack] [Priority: 1] {...` |

Your verdict: ______  Why: ______

## 3. test-220

- **Time:** 2022-01-29 15:25:16 UTC
- **Detector and rule:** wazuh, wazuh:9701: Dovecot Authentication Success.
- **Severity level:** 3 (Wazuh scale, 0 to 15)
- **Host:** 10.38.242.195 (mail), file `/var/log/mail.log`

```
Jan 29 15:25:16 mail dovecot: imap-login: Login: user=<tina.willis>, method=PLAIN, rip=172.24.251.90, lip=172.24.251.90, mpid=25091, TLS, session=<dwqQKLrW1JKsGPta>
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 92 | Dovecot Authentication Success. | 10.38.242.195 | 15:16:06 to 15:25:16 | `Jan 29 15:25:16 mail dovecot: imap-login: Login: user=<tina.willis>, method=PLAIN, rip=172.24.251.90, lip=172.24.251.90, mpid=25091, TLS, session=<dwq...` |
| 4 | AMiner: New user_acct parameter combination in Audit logs. | 10.38.242.195 | 15:19:12 to 15:19:13 | `type=USER_ACCT msg=audit(1643469553.322:12115): pid=24987 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="gemma.marsh" exe="/usr/lib...` |
| 4 | AMiner: New user_auth parameter combination in Audit logs. | 10.38.242.195 | 15:19:12 to 15:19:13 | `type=USER_AUTH msg=audit(1643469553.318:12114): pid=24987 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication acct="gemma.marsh" exe="/usr...` |
| 16 | AMiner: New event type. | 192.168.188.179 | 15:20:51 to 15:21:09 | `type=USER_CMD msg=audit(1643469669.480:2952): pid=28652 uid=1001 auid=4294967295 ses=4294967295 msg='cwd="/var/www/intranet.thomasmurray.shaw.info/wp-...` |
| 4 | AMiner: New user_start parameter combination in Audit logs. | 192.168.188.179 | 15:20:51 to 15:21:09 | `type=USER_START msg=audit(1643469669.480:2954): pid=28652 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:session_open acct="root" exe="/usr/bin/sudo...` |
| 2 | AMiner: New cred_refr parameter combination in Audit logs. | 192.168.188.179 | 15:21:04 to 15:21:09 | `type=CRED_REFR msg=audit(1643469669.480:2953): pid=28652 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="root" exe="/usr/bin/sudo" host...` |
| 2 | AMiner: New cred_disp parameter combination in Audit logs. | 192.168.188.179 | 15:21:05 to 15:21:09 | `type=CRED_DISP msg=audit(1643469669.484:2956): pid=28652 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="root" exe="/usr/bin/sudo" host...` |
| 2 | AMiner: New user_end parameter combination in Audit logs. | 192.168.188.179 | 15:21:05 to 15:21:09 | `type=USER_END msg=audit(1643469669.484:2955): pid=28652 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:session_close acct="root" exe="/usr/bin/sudo"...` |
| 2 | AMiner: New user_cmd parameter combination in Audit logs. | 192.168.188.179 | 15:21:04 to 15:21:09 | `type=USER_CMD msg=audit(1643469669.480:2952): pid=28652 uid=1001 auid=4294967295 ses=4294967295 msg='cwd="/var/www/intranet.thomasmurray.shaw.info/wp-...` |
| 4 | PAM: Login session opened. | 192.168.188.179 | 15:20:51 to 15:21:09 | `Jan 29 15:21:09 intranet-server sudo: pam_unix(sudo:session): session opened for user root by (uid=0)` |

Your verdict: ______  Why: ______

## 4. test-136

- **Time:** 2022-01-25 05:20:14 UTC
- **Detector and rule:** aminer, aminer:8: AMiner: High entropy in Apache Access referer.
- **Host:** 192.168.188.179, file `/var/log/apache2/intranet-access.log`

```
172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET /wp-includes/js/wp-embed.min.js?ver=5.8.3 HTTP/1.1" 200 1099 "http://intranet.thomasmurray.shaw.info/" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 5 | AMiner: New characters in Apache Access request. | 192.168.188.179 | 05:20:14 to 05:20:14 | `192.168.188.179 - - [25/Jan/2022:05:20:14 +0000] "POST /wp-cron.php?doing_wp_cron=1643088014.0896780490875244140625 HTTP/1.1" 200 150 "-" "WordPress/5...` |
| 2 | AMiner: New request method in Apache Access log. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 2 | AMiner: High entropy in Apache Access request. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: High entropy in Apache Access user agent. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: New event type. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: New status code in Apache Access log. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: High entropy in Apache Access referer. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: New characters in Apache Access referer. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET /wp-includes/js/wp-embed.min.js?ver=5.8.3 HTTP/1.1" 200 1099 "http://intranet.thomasmurray.shaw.i...` |
| 1 | AMiner: New ip address in DNS logs. | 172.27.180.4 | 05:20:09 to 05:20:09 | `Jan 25 05:20:09 dnsmasq[14596]: forwarded intranet.thomasmurray.shaw.info to 127.0.0.1` |
| 1 | AMiner: New event type. | 172.27.180.4 | 05:20:09 to 05:20:09 | `Jan 25 05:20:09 dnsmasq[14596]: nameserver 127.0.0.1 refused to do a recursive query` |

Your verdict: ______  Why: ______

## 5. test-209

- **Time:** 2022-01-16 08:26:29 UTC
- **Detector and rule:** wazuh, wazuh:2501: syslog: User authentication failure.
- **Severity level:** 5 (Wazuh scale, 0 to 15)
- **Host:** 172.21.131.50 (mail), file `/var/log/user.log`

```
Jan 16 08:26:29 mail HORDE: [horde] FAILED LOGIN for danny.jarvis to horde (172.21.129.224) [pid 4649 on line 198 of "/usr/share/horde/login.php"]
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 3 | Dovecot Invalid User Login Attempt. | 172.21.131.50 | 08:26:29 to 08:26:29 | `Jan 16 08:26:29 mail dovecot: imap-login: Disconnected (auth failed, 1 attempts in 4 secs): user=<danny.jarvis>, method=PLAIN, rip=172.21.131.50, lip=...` |
| 1 | syslog: User authentication failure. | 172.21.131.50 | 08:26:29 to 08:26:29 | `Jan 16 08:26:29 mail HORDE: [horde] FAILED LOGIN for danny.jarvis to horde (172.21.129.224) [pid 4649 on line 198 of "/usr/share/horde/login.php"]` |
| 1 | PAM: User login failed. | 172.21.131.50 | 08:26:25 to 08:26:25 | `Jan 16 08:26:25 mail auth: pam_unix(dovecot:auth): authentication failure; logname= uid=0 euid=0 tty=dovecot ruser=danny.jarvis rhost=172.21.131.50  u...` |
| 114 | Dovecot Authentication Success. | 172.21.131.50 | 08:18:23 to 08:29:29 | `Jan 16 08:26:41 mail dovecot: imap-login: Login: user=<danny.jarvis>, method=PLAIN, rip=172.21.131.50, lip=172.21.131.50, mpid=4959, TLS, session=<y0O...` |
| 6 | ClamAV database update | 172.21.131.50 | 08:25:43 to 08:26:03 | `Jan 16 08:26:03 mail freshclam[29970]: Sun Jan 16 08:26:03 2022 -> ClamAV update process started at Sun Jan 16 08:26:03 2022` |
| 20 | AMiner: New event type. | 172.21.131.50 | 08:23:08 to 08:27:38 | `Jan 16 08:27:14 mail sshd[4974]: Accepted publickey for gmorgan from 172.21.128.119 port 36704 ssh2: RSA SHA256:8wFbiaYPevKS/wYKnePO20v0iymTcrRh4Kr+1u...` |
| 5 | PAM: Login session opened. | 172.21.131.50 | 08:23:08 to 08:27:38 | `Jan 16 08:27:14 mail sshd[4974]: pam_unix(sshd:session): session opened for user gmorgan by (uid=0)` |
| 2 | sshd: authentication success. | 172.21.131.50 | 08:23:08 to 08:27:14 | `Jan 16 08:27:14 mail sshd[4974]: Accepted publickey for gmorgan from 172.21.128.119 port 36704 ssh2: RSA SHA256:8wFbiaYPevKS/wYKnePO20v0iymTcrRh4Kr+1u...` |
| 4 | AMiner: New user_acct parameter combination in Audit logs. | 172.21.131.50 | 08:23:08 to 08:27:14 | `type=USER_ACCT msg=audit(1642321634.781:8276): pid=4974 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="gmorgan" exe="/usr/sbin/sshd...` |
| 4 | AMiner: New login parameter combination in Audit logs. | 172.21.131.50 | 08:23:08 to 08:27:14 | `type=LOGIN msg=audit(1642321634.789:8278): pid=4974 uid=0 old-auid=4294967295 auid=1003 tty=(none) old-ses=4294967295 ses=252 res=1` |

Your verdict: ______  Why: ______

## 6. test-192

- **Time:** 2022-01-25 05:20:14 UTC
- **Detector and rule:** aminer, aminer:7: AMiner: New characters in Apache Access request.
- **Host:** 192.168.188.179, file `/var/log/apache2/intranet-access.log`

```
172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET /wp-content/themes/go/dist/css/design-styles/style-traditional.min.css?ver=1.5.2 HTTP/1.1" 200 1412 "http://intranet.thomasmurray.shaw.info/" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 4 | AMiner: New characters in Apache Access request. | 192.168.188.179 | 05:20:14 to 05:20:14 | `192.168.188.179 - - [25/Jan/2022:05:20:14 +0000] "POST /wp-cron.php?doing_wp_cron=1643088014.0896780490875244140625 HTTP/1.1" 200 150 "-" "WordPress/5...` |
| 2 | AMiner: New request method in Apache Access log. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 2 | AMiner: High entropy in Apache Access request. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 2 | AMiner: High entropy in Apache Access referer. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: High entropy in Apache Access user agent. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: New event type. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: New status code in Apache Access log. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET / HTTP/1.1" 200 6201 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ...` |
| 1 | AMiner: New characters in Apache Access referer. | 192.168.188.179 | 05:20:14 to 05:20:14 | `172.24.249.224 - - [25/Jan/2022:05:20:14 +0000] "GET /wp-includes/js/wp-embed.min.js?ver=5.8.3 HTTP/1.1" 200 1099 "http://intranet.thomasmurray.shaw.i...` |
| 1 | AMiner: New ip address in DNS logs. | 172.27.180.4 | 05:20:09 to 05:20:09 | `Jan 25 05:20:09 dnsmasq[14596]: forwarded intranet.thomasmurray.shaw.info to 127.0.0.1` |
| 1 | AMiner: New event type. | 172.27.180.4 | 05:20:09 to 05:20:09 | `Jan 25 05:20:09 dnsmasq[14596]: nameserver 127.0.0.1 refused to do a recursive query` |

Your verdict: ______  Why: ______

## 7. test-164

- **Time:** 2022-02-08 07:28:41 UTC
- **Detector and rule:** wazuh, wazuh:31101: Web server 400 error code.
- **Severity level:** 5 (Wazuh scale, 0 to 15)
- **Host:** 192.168.131.215, file `/var/log/apache2/intranet-access.log`

```
10.237.1.238 - - [08/Feb/2022:07:28:41 +0000] "GET /aa04078.html HTTP/1.1" 404 363 "https://intranet.mannsmith.harrison.com" "WPScan v3.8.20 (https://wpscan.com/wordpress-security-scanner)"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 4814 | AMiner: New request method in Apache Access log. | 192.168.131.215 | 07:28:41 to 07:29:33 | `10.237.1.238 - - [08/Feb/2022:07:28:41 +0000] "HEAD / HTTP/1.1" 200 232 "https://intranet.mannsmith.harrison.com" "WPScan v3.8.20 (https://wpscan.com/...` |
| 62687 | Web server 400 error code. | 192.168.131.215 | 07:28:43 to 07:33:41 | `10.237.1.238 - - [08/Feb/2022:07:28:43 +0000] "HEAD /searchreplacedb2.php HTTP/1.1" 404 146 "https://intranet.mannsmith.harrison.com" "WPScan v3.8.20 ...` |
| 321 | AMiner: New event type. | 192.168.131.215 | 07:28:43 to 07:33:40 | `[Tue Feb 08 07:28:43.765837 2022] [php7:error] [pid 27860] [client 10.237.1.238:49620] script '/var/www/intranet.mannsmith.harrison.com/searchreplaced...` |
| 142 | AMiner: New status code in Apache Access log. | 192.168.131.215 | 07:28:44 to 07:33:40 | `10.237.1.238 - - [08/Feb/2022:07:28:44 +0000] "GET /wp-content/uploads/ HTTP/1.1" 403 366 "https://intranet.mannsmith.harrison.com" "WPScan v3.8.20 (h...` |
| 9 | Apache: Attempt to access forbidden directory index. | 192.168.131.215 | 07:28:44 to 07:32:34 | `[Tue Feb 08 07:28:44.349443 2022] [autoindex:error] [pid 27717] [client 10.237.1.238:49622] AH01276: Cannot serve directory /var/www/intranet.mannsmit...` |
| 8 | Web server 500 error code (Internal Error). | 192.168.131.215 | 07:28:48 to 07:32:01 | `10.237.1.238 - - [08/Feb/2022:07:28:48 +0000] "GET /wp-content/themes/go/ HTTP/1.1" 500 191 "https://intranet.mannsmith.harrison.com" "WPScan v3.8.20 ...` |
| 4826 | Multiple web server 400 error codes from same source ip. | 192.168.131.215 | 07:28:52 to 07:33:41 | `10.237.1.238 - - [08/Feb/2022:07:28:52 +0000] "HEAD /wp-content/plugins/301-redirects/ HTTP/1.1" 404 3160 "https://intranet.mannsmith.harrison.com" "W...` |
| 95 | Apache: Attempt to access forbidden file or directory. | 192.168.131.215 | 07:28:53 to 07:33:40 | `[Tue Feb 08 07:28:53.429039 2022] [authz_core:error] [pid 28004] [client 10.237.1.238:49626] AH01630: client denied by server configuration: /var/www/...` |
| 410 | AMiner: New characters in Apache Access request. | 192.168.131.215 | 07:29:22 to 07:33:40 | `10.237.1.238 - - [08/Feb/2022:07:29:22 +0000] "HEAD /wp-content/themes/!timthumb.php HTTP/1.1" 404 146 "https://intranet.mannsmith.harrison.com" "WPSc...` |
| 81 | Suspicious URL access. | 192.168.131.215 | 07:29:26 to 07:33:40 | `10.237.1.238 - - [08/Feb/2022:07:29:26 +0000] "HEAD /.wp-config.swp HTTP/1.1" 404 146 "https://intranet.mannsmith.harrison.com" "WPScan v3.8.20 (https...` |

Your verdict: ______  Why: ______

## 8. test-170

- **Time:** 2022-01-15 09:16:10 UTC
- **Detector and rule:** aminer, aminer:18: AMiner: New user_start parameter combination in Audit logs.
- **Host:** 172.17.131.81, file `/var/log/audit/audit.log`

```
type=USER_START msg=audit(1642238170.872:2417): pid=10661 uid=0 auid=1003 ses=115 msg='op=PAM:session_open acct="hwarren" exe="/usr/sbin/sshd" hostname=172.17.130.196 addr=172.17.130.196 terminal=ssh res=success'
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 1 | AMiner: New service_start parameter combination in Audit logs. | 172.17.131.81 | 09:16:10 to 09:16:10 | `type=SERVICE_START msg=audit(1642238170.868:2416): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=user@1003 comm="systemd" exe="/lib/systemd/sys...` |
| 2 | AMiner: New user_acct parameter combination in Audit logs. | 172.17.131.81 | 09:16:10 to 09:16:10 | `type=USER_ACCT msg=audit(1642238170.852:2413): pid=10667 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="hwarren" exe="/lib/systemd/...` |
| 1 | AMiner: New user_start parameter combination in Audit logs. | 172.17.131.81 | 09:16:10 to 09:16:10 | `type=USER_START msg=audit(1642238170.852:2415): pid=10667 uid=0 auid=1003 ses=116 msg='op=PAM:session_open acct="hwarren" exe="/lib/systemd/systemd" h...` |
| 1 | AMiner: New login parameter combination in Audit logs. | 172.17.131.81 | 09:16:10 to 09:16:10 | `type=LOGIN msg=audit(1642238170.832:2412): pid=10661 uid=0 old-auid=4294967295 auid=1003 tty=(none) old-ses=4294967295 ses=115 res=1` |
| 1 | AMiner: New cred_acq parameter combination in Audit logs. | 172.17.131.81 | 09:16:10 to 09:16:10 | `type=CRED_ACQ msg=audit(1642238170.828:2411): pid=10661 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="hwarren" exe="/usr/sbin/sshd" h...` |
| 2 | PAM: Login session opened. | 172.17.131.81 | 09:16:10 to 09:16:10 | `Jan 15 09:16:10 mail systemd: pam_unix(systemd-user:session): session opened for user hwarren by (uid=0)` |
| 1 | sshd: authentication success. | 172.17.131.81 | 09:16:10 to 09:16:10 | `Jan 15 09:16:10 mail sshd[10661]: Accepted publickey for hwarren from 172.17.130.196 port 34438 ssh2: RSA SHA256:8wFbiaYPevKS/wYKnePO20v0iymTcrRh4Kr+1...` |
| 2 | PAM: Login session closed. | 172.17.131.81 | 09:16:27 to 09:16:27 | `Jan 15 09:16:27 mail sshd[10661]: pam_unix(sshd:session): session closed for user hwarren` |
| 81 | Dovecot Authentication Success. | 172.17.131.81 | 09:06:24 to 09:21:08 | `Jan 15 09:15:41 mail dovecot: imap-login: Login: user=<michael.davis>, method=PLAIN, rip=172.17.131.81, lip=172.17.131.81, mpid=10660, TLS, session=<6...` |
| 15 | Dovecot Authentication Success. | 192.168.131.228 | 09:16:17 to 09:17:43 | `Jan 15 09:16:17 jonesmorgan-mail dovecot: imap-login: Login: user=<susan.gregory>, method=PLAIN, rip=192.168.128.170, lip=192.168.128.170, mpid=4241, ...` |

Your verdict: ______  Why: ______

## 9. test-037

- **Time:** 2022-01-30 07:39:19 UTC
- **Detector and rule:** wazuh, wazuh:31101: Web server 400 error code.
- **Severity level:** 5 (Wazuh scale, 0 to 15)
- **Host:** 10.38.242.230, file `/var/log/apache2/other_vhosts_access.log`

```
cloud.dmz.flores.wheeler.biz:443 10.38.243.125 - - [30/Jan/2022:07:39:19 +0000] "GET /HNAP1 HTTP/1.1" 404 10482 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 4 | Web server 400 error code. | 10.38.242.230 | 07:39:18 to 07:39:19 | `cloud.dmz.flores.wheeler.biz:443 10.38.243.125 - - [30/Jan/2022:07:39:19 +0000] "POST /sdk HTTP/1.1" 404 10484 "-" "Mozilla/5.0 (compatible; Nmap Scri...` |
| 1 | Multiple web server 400 error codes from same source ip. | 10.38.242.230 | 07:39:19 to 07:39:19 | `cloud.dmz.flores.wheeler.biz:80 10.38.243.125 - - [30/Jan/2022:07:39:19 +0000] "GET /HNAP1 HTTP/1.1" 404 7521 "-" "Mozilla/5.0 (compatible; Nmap Scrip...` |
| 3 | Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed: ET SCAN Possible Nmap User-Ag... | 10.38.242.230 | 07:39:18 to 07:39:19 | `` |
| 2 | IDS event.: ET SCAN Possible Nmap User-Agent Observed | 10.38.242.230 | 07:39:18 to 07:39:19 | `01/30/2022-07:39:18.971915  [**] [1:2024364:4] ET SCAN Possible Nmap User-Agent Observed [**] [Classification: Web Application Attack] [Priority: 1] {...` |
| 1 | First time this IDS alert is generated.: ET SCAN Possible Nmap User-Agent Observed | 10.38.242.230 | 07:39:18 to 07:39:18 | `01/30/2022-07:39:18.971738  [**] [1:2024364:4] ET SCAN Possible Nmap User-Agent Observed [**] [Classification: Web Application Attack] [Priority: 1] {...` |
| 1 | AMiner: New event type. | 10.38.242.230 | 07:39:04 to 07:39:04 | `Jan 30 07:39:04 cloud-share sshd[13255]: Did not receive identification string from 10.38.243.125 port 53548` |
| 1 | sshd: insecure connection attempt (scan). | 10.38.242.230 | 07:39:04 to 07:39:04 | `Jan 30 07:39:04 cloud-share sshd[13255]: Did not receive identification string from 10.38.243.125 port 53548` |
| 104788 | Web server 400 error code. | 192.168.2.114 | 07:39:18 to 07:44:19 | `10.38.243.125 - - [30/Jan/2022:07:39:19 +0000] "GET /HNAP1 HTTP/1.1" 404 3273 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/bo...` |
| 24 | AMiner: New status code in Apache Access log. | 10.38.243.24 | 07:39:10 to 07:39:19 | `10.38.243.125 - - [30/Jan/2022:07:39:19 +0000] "GET / HTTP/1.0" 403 3270 "-" "-"` |
| 23 | Web server 400 error code. | 10.38.243.24 | 07:39:10 to 07:39:19 | `10.38.243.125 - - [30/Jan/2022:07:39:19 +0000] "GET /HNAP1 HTTP/1.1" 403 3270 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/bo...` |

Your verdict: ______  Why: ______

## 10. test-295

- **Time:** 2022-01-29 05:27:25 UTC
- **Detector and rule:** aminer, aminer:15: AMiner: New service_stop parameter combination in Audit logs.
- **Host:** 192.168.3.116, file `/var/log/audit/audit.log`

```
type=SERVICE_STOP msg=audit(1643434045.225:726): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=magnam comm="systemd" exe="/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 1 | AMiner: New service_start parameter combination in Audit logs. | 192.168.3.116 | 05:27:25 to 05:27:25 | `type=SERVICE_START msg=audit(1643434045.225:725): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=magnam comm="systemd" exe="/lib/systemd/systemd...` |
| 1 | AMiner: Unusual occurrence frequencies of Apache Access request methods. | 172.27.181.174 | 05:28:17 to 05:28:17 | `172.27.183.131 - - [29/Jan/2022:05:28:17 +0000] "GET / HTTP/1.1" 302 3203 "-" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox...` |
| 12 | Dovecot Authentication Success. | 172.27.181.174 | 05:28:24 to 05:28:26 | `Jan 29 05:28:24 fischer-mail dovecot: imap-login: Login: user=<kieran.hughes>, method=PLAIN, rip=172.27.183.191, lip=172.27.183.191, mpid=25557, TLS, ...` |
| 1 | ClamAV database update | 172.27.181.174 | 05:26:12 to 05:26:12 | `Jan 29 05:26:12 fischer-mail freshclam[29757]: Sat Jan 29 05:26:12 2022 -> ClamAV update process started at Sat Jan 29 05:26:12 2022` |
| 1 | ClamAV database update | 172.27.183.191 | 05:31:15 to 05:31:15 | `Jan 29 05:31:15 sanchez-mail freshclam[30410]: Sat Jan 29 05:31:15 2022 -> ClamAV update process started at Sat Jan 29 05:31:15 2022` |
| 6 | Suricata: Alert - ET POLICY GNU/Linux APT User-Agent Outbound likely related to package ma... | 10.38.242.230 | 05:18:58 to 05:18:58 | `` |
| 5 | IDS event.: ET POLICY GNU/Linux APT User-Agent Outbound likely related to package manageme... | 10.38.242.230 | 05:18:58 to 05:18:58 | `01/29/2022-05:18:58.264926  [**] [1:2013504:6] ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management [**] [Classification: ...` |
| 6 | Suricata: Alert - ET POLICY GNU/Linux APT User-Agent Outbound likely related to package ma... | 172.27.180.4 | 05:18:58 to 05:18:58 | `` |
| 5 | IDS event.: ET POLICY GNU/Linux APT User-Agent Outbound likely related to package manageme... | 172.27.180.4 | 05:18:58 to 05:18:58 | `01/29/2022-05:18:58.263828  [**] [1:2013504:6] ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management [**] [Classification: ...` |
| 1 | Multiple IDS alerts for same id.: ET POLICY GNU/Linux APT User-Agent Outbound likely relat... | 172.27.180.4 | 05:18:58 to 05:18:58 | `01/29/2022-05:18:58.196767  [**] [1:2013504:6] ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management [**] [Classification: ...` |

Your verdict: ______  Why: ______

## 11. test-059

- **Time:** 2022-01-27 19:29:53 UTC
- **Detector and rule:** aminer, aminer:36: AMiner: CPU value deviates from average in monitoring logs.
- **Host:** 192.168.1.116, file `/var/log/logstash/intranet-server/system.cpu.log`

```
{"tags":["beats_input_raw_event"],"host":{"name":"intranet-server","cpu":{"pct":0.0851}},"event":{"duration":1697981,"dataset":"system.cpu","module":"system"},"agent":{"ephemeral_id":"60467123-ae3b-4339-bc93-ff506807789c","type":"metricbeat","version":"7.13.2","id":"fe2b129b-2792-44df-b7e6-ed5439c2b628","hostname":"intranet-server","name":"intranet-server"},"system":{"cpu":{"total":{"pct":0.0851,"norm":{"pct":0.0851}},"user":{"pct":0.0335,"norm":{"pct":0.0335}},"iowait":{"pct":0,"norm":{"pct":0}},"idle":{"pct":0.9149,"norm":{"pct":0.9149}},"system":{"pct":0.045,"norm":{"pct":0.045}},"nice":{"pct":0,"norm":{"pct":0}},"irq":{"pct":0,"norm":{"pct":0}},"cores":1,"softirq":{"pct":0.0014,"norm":{"pct":0.0014}},"steal":{"pct":0.0052,"norm":{"pct":0.0052}}}},"@timestamp":"2022-01-27T19:29:53.304Z","metricset":{"name":"cpu","period":45000},"service":{"type":"system"},"@version":"1","ecs":{"version":"1.9.0"}}
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 45 | Dovecot Authentication Success. | 10.38.242.195 | 19:23:42 to 19:27:50 | `Jan 27 19:27:50 mail dovecot: imap-login: Login: user=<susan.wallace>, method=PLAIN, rip=172.24.251.90, lip=172.24.251.90, mpid=4570, TLS, session=<3J...` |

Your verdict: ______  Why: ______

## 12. test-065

- **Time:** 2022-01-30 07:32:52 UTC
- **Detector and rule:** wazuh, wazuh:9701: Dovecot Authentication Success.
- **Severity level:** 3 (Wazuh scale, 0 to 15)
- **Host:** 172.27.183.191 (sanchez-mail), file `/var/log/mail.info`

```
Jan 30 07:32:52 sanchez-mail dovecot: imap-login: Login: user=<gerald.jarvis>, method=PLAIN, rip=172.27.181.174, lip=172.27.181.174, mpid=3351, TLS, session=<HBsArcfWzp6sG7Wu>
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 38 | Dovecot Authentication Success. | 172.27.183.191 | 07:24:59 to 07:34:53 | `Jan 30 07:32:52 sanchez-mail dovecot: imap-login: Login: user=<gerald.jarvis>, method=PLAIN, rip=172.27.181.174, lip=172.27.181.174, mpid=3351, TLS, s...` |
| 1 | ClamAV database update | 172.27.183.191 | 07:25:09 to 07:25:09 | `Jan 30 07:25:09 sanchez-mail freshclam[30410]: Sun Jan 30 07:25:09 2022 -> ClamAV update process started at Sun Jan 30 07:25:09 2022` |
| 54 | Dovecot Authentication Success. | 10.38.242.195 | 07:25:38 to 07:37:08 | `Jan 30 07:32:58 mail dovecot: imap-login: Login: user=<april.jackson>, method=PLAIN, rip=10.38.242.195, lip=10.38.242.195, mpid=9215, TLS, session=<qI...` |
| 20 | IDS event.: SURICATA TLS invalid handshake message | 10.38.243.24 | 07:26:26 to 07:35:51 | `01/30/2022-07:32:23.838060  [**] [1:2230003:1] SURICATA TLS invalid handshake message [**] [Classification: Generic Protocol Command Decode] [Priority...` |
| 20 | Suricata: Alert - SURICATA TLS invalid handshake message: SURICATA TLS invalid handshake m... | 10.38.243.24 | 07:26:26 to 07:35:51 | `` |
| 20 | IDS event.: SURICATA TLS invalid record/traffic | 10.38.243.24 | 07:26:26 to 07:35:51 | `01/30/2022-07:32:23.838060  [**] [1:2230010:1] SURICATA TLS invalid record/traffic [**] [Classification: Generic Protocol Command Decode] [Priority: 3...` |
| 20 | Suricata: Alert - SURICATA TLS invalid record/traffic: SURICATA TLS invalid record/traffic | 10.38.243.24 | 07:26:26 to 07:35:51 | `` |
| 185 | Suricata: Alert - ET INFO Observed DNS Query to .biz TLD: ET INFO Observed DNS Query to .b... | 10.38.243.125 | 07:24:34 to 07:35:17 | `` |
| 181 | IDS event.: ET INFO Observed DNS Query to .biz TLD | 10.38.243.125 | 07:24:34 to 07:35:17 | `01/30/2022-07:32:15.710925  [**] [1:2027863:4] ET INFO Observed DNS Query to .biz TLD [**] [Classification: Potentially Bad Traffic] [Priority: 2] {UD...` |
| 33 | Dovecot Authentication Success. | 172.27.182.4 | 07:24:47 to 07:36:39 | `Jan 30 07:31:57 khanwood-mail dovecot: imap-login: Login: user=<megan.stone>, method=PLAIN, rip=172.27.181.253, lip=172.27.181.253, mpid=21616, TLS, s...` |

Your verdict: ______  Why: ______

## 13. test-270

- **Time:** 2022-01-29 15:14:53 UTC
- **Detector and rule:** aminer, aminer:36: AMiner: CPU value deviates from average in monitoring logs.
- **Host:** 192.168.1.116, file `/var/log/logstash/intranet-server/system.cpu.log`

```
{"tags":["beats_input_raw_event"],"host":{"name":"intranet-server","cpu":{"pct":1}},"event":{"module":"system","duration":1004750,"dataset":"system.cpu"},"metricset":{"name":"cpu","period":45000},"service":{"type":"system"},"@timestamp":"2022-01-29T15:14:53.304Z","system":{"cpu":{"total":{"pct":1,"norm":{"pct":1}},"user":{"pct":0.0242,"norm":{"pct":0.0242}},"iowait":{"pct":0,"norm":{"pct":0}},"idle":{"pct":0,"norm":{"pct":0}},"system":{"pct":0.034,"norm":{"pct":0.034}},"nice":{"pct":0.9409,"norm":{"pct":0.9409}},"cores":1,"irq":{"pct":0,"norm":{"pct":0}},"softirq":{"pct":2.0E-4,"norm":{"pct":2.0E-4}},"steal":{"pct":7.0E-4,"norm":{"pct":7.0E-4}}}},"agent":{"ephemeral_id":"60467123-ae3b-4339-bc93-ff506807789c","type":"metricbeat","version":"7.13.2","id":"fe2b129b-2792-44df-b7e6-ed5439c2b628","hostname":"intranet-server","name":"intranet-server"},"@version":"1","ecs":{"version":"1.9.0"}}
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 120 | Dovecot Authentication Success. | 10.38.242.195 | 15:05:10 to 15:19:46 | `Jan 29 15:14:56 mail dovecot: imap-login: Login: user=<samantha.hayes>, method=PLAIN, rip=172.24.251.90, lip=172.24.251.90, mpid=24911, TLS, session=<...` |
| 47 | AMiner: New ip address in DNS logs. | 172.27.183.254 | 15:16:48 to 15:18:07 | `Jan 29 15:16:48 dnsmasq[14635]: query[A] example.org from 10.70.32.61` |
| 4 | AMiner: New user_acct parameter combination in Audit logs. | 10.38.242.195 | 15:19:12 to 15:19:13 | `type=USER_ACCT msg=audit(1643469552.174:12109): pid=24987 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="gemma.marsh" exe="/usr/lib...` |
| 4 | AMiner: New user_auth parameter combination in Audit logs. | 10.38.242.195 | 15:19:12 to 15:19:13 | `type=USER_AUTH msg=audit(1643469552.170:12108): pid=24987 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication acct="gemma.marsh" exe="/usr...` |
| 1 | ClamAV database update | 10.70.33.128 | 15:07:30 to 15:07:30 | `Jan 29 15:07:30 collinsbecker-mail freshclam[28558]: Sat Jan 29 15:07:30 2022 -> ClamAV update process started at Sat Jan 29 15:07:30 2022` |
| 2 | IDS event.: SURICATA TLS invalid handshake message | 172.27.180.4 | 15:05:01 to 15:05:01 | `01/29/2022-15:05:01.805599  [**] [1:2230003:1] SURICATA TLS invalid handshake message [**] [Classification: Generic Protocol Command Decode] [Priority...` |
| 2 | Suricata: Alert - SURICATA TLS invalid handshake message: SURICATA TLS invalid handshake m... | 172.27.180.4 | 15:05:01 to 15:05:01 | `` |
| 2 | IDS event.: SURICATA TLS invalid record/traffic | 172.27.180.4 | 15:05:01 to 15:05:01 | `01/29/2022-15:05:01.805599  [**] [1:2230010:1] SURICATA TLS invalid record/traffic [**] [Classification: Generic Protocol Command Decode] [Priority: 3...` |
| 2 | Suricata: Alert - SURICATA TLS invalid record/traffic: SURICATA TLS invalid record/traffic | 172.27.180.4 | 15:05:01 to 15:05:01 | `` |

Your verdict: ______  Why: ______

## 14. test-169

- **Time:** 2022-01-19 00:00:05 UTC
- **Detector and rule:** aminer, aminer:28: AMiner: New query record in DNS logs.
- **Host:** 192.168.127.254, file `/var/log/dnsmasq.log`

```
Jan 19 00:00:05 dnsmasq[14529]: query[A] 3x6-.644-.iLaGOlfMHZKaedV*6n4J0GKBRrxMMXdIRorZ-.sqg1MoMTkg6RESb5dh7gLP6G3Le0QO7v/6Vk-.Zcfk/uFTp8a8MZSXEU7f3kBmDMWu86cnmIDF-.oG9vX9ilru2mWRwqqMSGOb9WjJz1BvfO7Y84-.4ZPBFWmyuyZ57PQZ6dSvzohsgzdMaM2F4lHE-.customers_2018.xlsx.db-99.brown.com from 192.168.96.4
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 3 | AMiner: New ip address in DNS logs. | 192.168.127.254 | 00:00:05 to 00:02:53 | `Jan 19 00:00:05 dnsmasq[14529]: query[A] 3x6-.644-.iLaGOlfMHZKaedV*6n4J0GKBRrxMMXdIRorZ-.sqg1MoMTkg6RESb5dh7gLP6G3Le0QO7v/6Vk-.Zcfk/uFTp8a8MZSXEU7f3kB...` |
| 3 | AMiner: New event type. | 192.168.127.254 | 00:00:05 to 00:00:05 | `Jan 19 00:00:05 dnsmasq[14529]: query[A] 3x6-.644-.iLaGOlfMHZKaedV*6n4J0GKBRrxMMXdIRorZ-.sqg1MoMTkg6RESb5dh7gLP6G3Le0QO7v/6Vk-.Zcfk/uFTp8a8MZSXEU7f3kB...` |
| 1 | AMiner: High entropy in DNS domain. | 192.168.127.254 | 00:00:05 to 00:00:05 | `Jan 19 00:00:05 dnsmasq[14529]: query[A] 3x6-.644-.iLaGOlfMHZKaedV*6n4J0GKBRrxMMXdIRorZ-.sqg1MoMTkg6RESb5dh7gLP6G3Le0QO7v/6Vk-.Zcfk/uFTp8a8MZSXEU7f3kB...` |
| 1 | AMiner: New characters in DNS domain. | 192.168.127.254 | 00:00:17 to 00:00:17 | `Jan 19 00:00:17 dnsmasq[14529]: query[A] 3x6-.645-.KLVUK0VL2WHYZAI3AAwW7JyEAasD35ayooWV-.KWd73Ba2cfjUqf4/hjqL1**gkbQwZDNezbKQ-.fVVDX6Zf2KWpTVdJMKMCG2Z...` |
| 1 | AMiner: New query record in DNS logs. | 192.168.127.254 | 00:02:53 to 00:02:53 | `Jan 19 00:02:53 dnsmasq[14529]: query[AAAA] motd.ubuntu.com from 192.168.96.4` |
| 4 | AMiner: New ip address in DNS logs. | 10.132.56.1 | 00:00:05 to 00:03:45 | `Jan 19 00:00:05 dnsmasq[14755]: query[A] 3x6-.644-.iLaGOlfMHZKaedV*6n4J0GKBRrxMMXdIRorZ-.sqg1MoMTkg6RESb5dh7gLP6G3Le0QO7v/6Vk-.Zcfk/uFTp8a8MZSXEU7f3kB...` |
| 1 | AMiner: New event type. | 172.21.240.106 | 00:00:04 to 00:00:04 | `{"host":{"cpu":{"pct":0.0763},"name":"intranet-server"},"service":{"type":"system"},"ecs":{"version":"1.9.0"},"tags":["beats_input_raw_event"],"metric...` |
| 8 | AMiner: New event type. | 10.132.56.204 | 00:00:01 to 00:00:02 | `type=CRED_DISP msg=audit(1642550402.242:576): pid=32194 uid=0 auid=33 ses=114 msg='op=PAM:setcred acct="www-data" exe="/usr/sbin/cron" hostname=? addr...` |
| 2 | AMiner: New cred_disp parameter combination in Audit logs. | 10.132.56.204 | 00:00:01 to 00:00:02 | `type=CRED_DISP msg=audit(1642550402.242:576): pid=32194 uid=0 auid=33 ses=114 msg='op=PAM:setcred acct="www-data" exe="/usr/sbin/cron" hostname=? addr...` |
| 2 | AMiner: New user_end parameter combination in Audit logs. | 10.132.56.204 | 00:00:01 to 00:00:02 | `type=USER_END msg=audit(1642550402.242:577): pid=32194 uid=0 auid=33 ses=114 msg='op=PAM:session_close acct="www-data" exe="/usr/sbin/cron" hostname=?...` |

Your verdict: ______  Why: ______

## 15. test-221

- **Time:** 2022-01-15 06:26:59 UTC
- **Detector and rule:** aminer, aminer:3: AMiner: New event type.
- **Host:** 172.17.131.81, file `/var/log/user.log`

```
Jan 15 06:26:59 mail HORDE: [horde] Login success for daniel.morgan to horde (172.17.130.37) [pid 5787 on line 163 of "/usr/share/horde/login.php"]
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 21 | Dovecot Authentication Success. | 172.17.131.81 | 06:26:59 to 06:30:27 | `Jan 15 06:26:59 mail dovecot: imap-login: Login: user=<daniel.morgan>, method=PLAIN, rip=172.17.131.81, lip=172.17.131.81, mpid=9147, TLS, session=<Aa...` |
| 9 | AMiner: New event type. | 172.17.131.81 | 06:25:05 to 06:30:27 | `Jan 15 06:26:59 mail dovecot: imap-login: Login: user=<daniel.morgan>, method=PLAIN, rip=172.17.131.81, lip=172.17.131.81, mpid=9147, TLS, session=<Aa...` |
| 1 | AMiner: New user_acct parameter combination in Audit logs. | 172.17.131.81 | 06:26:59 to 06:26:59 | `type=USER_ACCT msg=audit(1642228019.416:2023): pid=9145 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="daniel.morgan" exe="/usr/lib...` |
| 1 | AMiner: New user_auth parameter combination in Audit logs. | 172.17.131.81 | 06:26:59 to 06:26:59 | `type=USER_AUTH msg=audit(1642228019.416:2022): pid=9145 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication acct="daniel.morgan" exe="/usr...` |
| 4 | AMiner: New characters in Apache Access request. | 172.17.130.37 | 06:26:59 to 06:28:44 | `172.17.130.196 - - [15/Jan/2022:06:26:59 +0000] "GET /js/date/en-US.js?v=d0d0749382c4cc649651134fc974b2e8 HTTP/1.1" 200 2714 "https://mail.price.fox.o...` |
| 2 | AMiner: New characters in Apache Access referer. | 172.17.130.37 | 06:26:59 to 06:28:44 | `172.17.130.196 - - [15/Jan/2022:06:26:59 +0000] "GET /imp/themes/default/mime.css HTTP/1.1" 200 494 "https://mail.price.fox.org/imp/dynamic.php?page=m...` |
| 1 | AMiner: New status code in Apache Access log. | 172.17.130.37 | 06:26:52 to 06:26:52 | `172.17.130.196 - - [15/Jan/2022:06:26:52 +0000] "GET / HTTP/1.1" 302 447 "-" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/...` |
| 59 | AMiner: High entropy in DNS domain. | 192.168.255.254 | 06:20:20 to 06:31:16 | `Jan 15 06:26:42 dnsmasq[14460]: query[A] example.org from 192.168.128.4` |
| 36 | AMiner: High entropy in DNS domain. | 10.35.32.1 | 06:20:20 to 06:30:27 | `Jan 15 06:26:42 dnsmasq[14522]: query[A] example.org from 172.17.130.196` |
| 8 | AMiner: New event type. | 172.17.130.196 | 06:26:40 to 06:26:41 | `2022-01-15 06:26:41 dmorgan/192.168.130.84:58873 PUSH: Received control message: 'PUSH_REQUEST'` |

Your verdict: ______  Why: ______

## 16. test-237

- **Time:** 2022-02-08 07:31:10 UTC
- **Detector and rule:** aminer, aminer:3: AMiner: New event type.
- **Host:** 192.168.131.215, file `/var/log/apache2/intranet-error.log`

```
[Tue Feb 08 07:31:10.034588 2022] [authz_core:error] [pid 28054] [client 10.237.1.238:50186] AH01630: client denied by server configuration: /usr/share/javascript/jquery/.htaccess_
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 429 | AMiner: New event type. | 192.168.131.215 | 07:28:43 to 07:36:09 | `[Tue Feb 08 07:31:10.027344 2022] [authz_core:error] [pid 28054] [client 10.237.1.238:50186] AH01630: client denied by server configuration: /usr/shar...` |
| 143 | Apache: Attempt to access forbidden file or directory. | 192.168.131.215 | 07:28:53 to 07:35:56 | `[Tue Feb 08 07:31:10.029786 2022] [authz_core:error] [pid 28054] [client 10.237.1.238:50186] AH01630: client denied by server configuration: /usr/shar...` |
| 98233 | Web server 400 error code. | 192.168.131.215 | 07:28:41 to 07:36:10 | `10.237.1.238 - - [08/Feb/2022:07:31:10 +0000] "GET /javascript/jquery/.hta HTTP/1.1" 403 366 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 7563 | Multiple web server 400 error codes from same source ip. | 192.168.131.215 | 07:28:52 to 07:36:10 | `10.237.1.238 - - [08/Feb/2022:07:31:10 +0000] "GET /javascript/jquery/~lp HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 627 | AMiner: New characters in Apache Access request. | 192.168.131.215 | 07:29:22 to 07:36:06 | `10.237.1.238 - - [08/Feb/2022:07:31:10 +0000] "GET /javascript/jquery/@ HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 228 | AMiner: New status code in Apache Access log. | 192.168.131.215 | 07:28:44 to 07:35:56 | `10.237.1.238 - - [08/Feb/2022:07:31:10 +0000] "GET /javascript/jquery/.hta HTTP/1.1" 403 366 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 121 | Suspicious URL access. | 192.168.131.215 | 07:29:26 to 07:35:56 | `10.237.1.238 - - [08/Feb/2022:07:31:10 +0000] "GET /javascript/jquery/.history HTTP/1.1" 404 3377 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5...` |
| 46 | Common web attack. | 192.168.131.215 | 07:29:41 to 07:36:07 | `10.237.1.238 - - [08/Feb/2022:07:31:10 +0000] "GET /javascript/jquery/_mem_bin HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5....` |
| 16 | Apache: Attempt to access forbidden directory index. | 192.168.131.215 | 07:28:44 to 07:35:56 | `[Tue Feb 08 07:31:09.972433 2022] [autoindex:error] [pid 28044] [client 10.237.1.238:50184] AH01276: Cannot serve directory /usr/share/javascript/jque...` |
| 10 | Web server 500 error code (Internal Error). | 192.168.131.215 | 07:28:48 to 07:34:53 | `10.237.1.238 - - [08/Feb/2022:07:32:01 +0000] "GET /wp-admin/includes/admin.php HTTP/1.1" 500 191 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5...` |

Your verdict: ______  Why: ______

## 17. test-182

- **Time:** 2022-01-29 14:39:56 UTC
- **Detector and rule:** aminer, aminer:6: AMiner: High entropy in Apache Access request.
- **Host:** 192.168.188.179, file `/var/log/apache2/intranet-access.log`

```
172.24.249.224 - - [29/Jan/2022:14:39:56 +0000] "GET /wp-content/uploads/2022/01/zrhrldsngi-1643467181.254.php?wp_meta=WyJteXNxbCIsICItdSIsICJ3b3JkcHJlc3MiLCAiLXB0YWlub294M2FlZGVlU2giLCAid29yZHByZXNzX2RiIiwgIi1lIiwgIlwic2VsZWN0ICogZnJvbSB3cF91c2Vyc1wiIl0%3D HTTP/1.1" 200 507430 "-" "python-requests/2.27.1"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 2 | AMiner: High entropy in Apache Access request. | 192.168.188.179 | 14:40:01 to 14:40:28 | `172.24.249.224 - - [29/Jan/2022:14:40:01 +0000] "GET /wp-content/uploads/2022/01/zrhrldsngi-1643467181.254.php?wp_meta=WyJ3Z2V0IiwgImh0dHBzOi8vZ2l0aHV...` |
| 33 | AMiner: New event type. | 192.168.188.179 | 14:38:53 to 14:39:26 | `[Sat Jan 29 14:39:26.554232 2022] [php7:error] [pid 27288] [client 172.24.249.224:57872] script '/var/www/intranet.thomasmurray.shaw.info/xmlrpc_serve...` |
| 4796 | Web server 400 error code. | 192.168.188.179 | 14:38:52 to 14:39:26 | `172.24.249.224 - - [29/Jan/2022:14:39:26 +0000] "GET /web3 HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 368 | Multiple web server 400 error codes from same source ip. | 192.168.188.179 | 14:38:58 to 14:39:26 | `172.24.249.224 - - [29/Jan/2022:14:39:26 +0000] "GET /webvpn HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 17 | AMiner: New status code in Apache Access log. | 192.168.188.179 | 14:38:53 to 14:39:26 | `172.24.249.224 - - [29/Jan/2022:14:39:26 +0000] "GET /wp-admin HTTP/1.1" 301 493 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 7 | Apache: Attempt to access forbidden file or directory. | 192.168.188.179 | 14:39:14 to 14:39:23 | `[Sat Jan 29 14:39:23.799458 2022] [authz_core:error] [pid 28261] [client 172.24.249.224:57854] AH01630: client denied by server configuration: /var/ww...` |
| 12 | Suspicious URL access. | 192.168.188.179 | 14:38:59 to 14:39:23 | `172.24.249.224 - - [29/Jan/2022:14:39:23 +0000] "GET /server-status HTTP/1.1" 403 366 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 2 | Common web attack. | 192.168.188.179 | 14:39:14 to 14:39:21 | `172.24.249.224 - - [29/Jan/2022:14:39:21 +0000] "GET /msadc HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 31 | AMiner: New characters in Apache Access request. | 192.168.188.179 | 14:38:59 to 14:39:20 | `172.24.249.224 - - [29/Jan/2022:14:39:20 +0000] "GET /lost+found HTTP/1.1" 404 363 "-" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"` |
| 731 | AMiner: New request method in Apache Access log. | 192.168.188.179 | 14:38:52 to 14:39:04 | `172.24.249.224 - - [29/Jan/2022:14:39:04 +0000] "HEAD /?attachment_id=98 HTTP/1.1" 404 332 "https://intranet.thomasmurray.shaw.info" "WPScan v3.8.20 (...` |

Your verdict: ______  Why: ______

## 18. test-268

- **Time:** 2022-01-26 00:00:07 UTC
- **Detector and rule:** aminer, aminer:30: AMiner: High entropy in DNS domain.
- **Host:** 172.27.183.254, file `/var/log/dnsmasq.log`

```
Jan 26 00:00:07 dnsmasq[12225]: query[A] 3x6-.212-.oPaQCRL5IzKKrCRSP1py8/B0Ry7uaIMMBHjNhJabS2dTPkYuNde-.cnx6a2DyC1oUo7*834aZH6PddSWOwiBUNrMw/u*FLBoaw/XBCGQ-.aL0xyMPzZRYIB/xXCTiadeX2vT2SSZBI9LbJT20Iv0SO0zYb1bx-.customers_2013.xlsx.mttydlmfikviqpumsexff.info from 172.27.180.4
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 3 | AMiner: New event type. | 172.27.183.254 | 00:00:07 to 00:00:07 | `Jan 26 00:00:07 dnsmasq[12225]: query[A] 3x6-.212-.oPaQCRL5IzKKrCRSP1py8/B0Ry7uaIMMBHjNhJabS2dTPkYuNde-.cnx6a2DyC1oUo7*834aZH6PddSWOwiBUNrMw/u*FLBoaw/...` |
| 2 | AMiner: New ip address in DNS logs. | 172.27.183.254 | 00:00:07 to 00:00:07 | `Jan 26 00:00:07 dnsmasq[12225]: query[A] 3x6-.212-.oPaQCRL5IzKKrCRSP1py8/B0Ry7uaIMMBHjNhJabS2dTPkYuNde-.cnx6a2DyC1oUo7*834aZH6PddSWOwiBUNrMw/u*FLBoaw/...` |
| 1 | AMiner: New query record in DNS logs. | 172.27.183.254 | 00:00:07 to 00:00:07 | `Jan 26 00:00:07 dnsmasq[12225]: query[A] 3x6-.212-.oPaQCRL5IzKKrCRSP1py8/B0Ry7uaIMMBHjNhJabS2dTPkYuNde-.cnx6a2DyC1oUo7*834aZH6PddSWOwiBUNrMw/u*FLBoaw/...` |
| 2 | AMiner: New characters in DNS domain. | 172.27.183.254 | 00:00:21 to 00:00:33 | `Jan 26 00:00:21 dnsmasq[12225]: query[A] 3x6-.213-.tv35P6y0SNiOIzIkwZDSdBCe/l9ziSPfCTKnjYo7mDzCJoWkq1f-.QZBh2Gr2gkW8aFlQr9ZTpv/4qV*8XGLgXrLJQAoDA47SPF...` |
| 2 | AMiner: New ip address in DNS logs. | 172.27.180.4 | 00:00:07 to 00:00:07 | `Jan 26 00:00:07 dnsmasq[14167]: query[A] 3x6-.212-.oPaQCRL5IzKKrCRSP1py8/B0Ry7uaIMMBHjNhJabS2dTPkYuNde-.cnx6a2DyC1oUo7*834aZH6PddSWOwiBUNrMw/u*FLBoaw/...` |
| 9 | AMiner: New event type. | 10.38.242.230 | 00:00:01 to 00:00:03 | `type=CRED_DISP msg=audit(1643155203.183:547): pid=7724 uid=0 auid=33 ses=108 msg='op=PAM:setcred acct="www-data" exe="/usr/sbin/cron" hostname=? addr=...` |
| 2 | AMiner: New cred_disp parameter combination in Audit logs. | 10.38.242.230 | 00:00:01 to 00:00:03 | `type=CRED_DISP msg=audit(1643155203.183:547): pid=7724 uid=0 auid=33 ses=108 msg='op=PAM:setcred acct="www-data" exe="/usr/sbin/cron" hostname=? addr=...` |
| 2 | AMiner: New user_end parameter combination in Audit logs. | 10.38.242.230 | 00:00:01 to 00:00:03 | `type=USER_END msg=audit(1643155203.183:548): pid=7724 uid=0 auid=33 ses=108 msg='op=PAM:session_close acct="www-data" exe="/usr/sbin/cron" hostname=? ...` |
| 2 | AMiner: New login parameter combination in Audit logs. | 10.38.242.230 | 00:00:01 to 00:00:01 | `type=LOGIN msg=audit(1643155201.759:545): pid=7724 uid=0 old-auid=4294967295 auid=33 tty=(none) old-ses=4294967295 ses=108 res=1` |
| 2 | AMiner: New user_start parameter combination in Audit logs. | 10.38.242.230 | 00:00:01 to 00:00:01 | `type=USER_START msg=audit(1643155201.763:546): pid=7724 uid=0 auid=33 ses=108 msg='op=PAM:session_open acct="www-data" exe="/usr/sbin/cron" hostname=?...` |

Your verdict: ______  Why: ______

## 19. test-120

- **Time:** 2022-02-08 08:28:41 UTC
- **Detector and rule:** suricata, suricata:2027865: IDS event.
- **Signature:** ET INFO Observed DNS Query to .cloud TLD
- **Severity level:** 6 (Wazuh scale, 0 to 15)
- **Host:** 192.168.128.1, file `/var/log/suricata/fast.log`

```
02/08/2022-08:28:41.953849  [**] [1:2027865:4] ET INFO Observed DNS Query to .cloud TLD [**] [Classification: Potentially Bad Traffic] [Priority: 2] {UDP} 172.28.192.4:23547 -> 172.28.255.254:53
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 2 | Suricata: Alert - ET INFO Observed DNS Query to .cloud TLD: ET INFO Observed DNS Query to ... | 192.168.128.1 | 08:28:41 to 08:28:41 | `` |
| 1 | IDS event.: ET INFO Observed DNS Query to .cloud TLD | 192.168.128.1 | 08:28:41 to 08:28:41 | `02/08/2022-08:28:41.953697  [**] [1:2027865:4] ET INFO Observed DNS Query to .cloud TLD [**] [Classification: Potentially Bad Traffic] [Priority: 2] {...` |
| 56 | IDS event.: ET INFO Observed DNS Query to .biz TLD | 192.168.128.1 | 08:18:43 to 08:33:37 | `02/08/2022-08:28:37.155530  [**] [1:2027863:4] ET INFO Observed DNS Query to .biz TLD [**] [Classification: Potentially Bad Traffic] [Priority: 2] {UD...` |
| 56 | Suricata: Alert - ET INFO Observed DNS Query to .biz TLD: ET INFO Observed DNS Query to .b... | 192.168.128.1 | 08:18:43 to 08:33:37 | `` |
| 4 | IDS event.: SURICATA TLS invalid handshake message | 192.168.128.1 | 08:19:49 to 08:19:49 | `02/08/2022-08:19:49.246486  [**] [1:2230003:1] SURICATA TLS invalid handshake message [**] [Classification: Generic Protocol Command Decode] [Priority...` |
| 4 | Suricata: Alert - SURICATA TLS invalid handshake message: SURICATA TLS invalid handshake m... | 192.168.128.1 | 08:19:49 to 08:19:49 | `` |
| 4 | IDS event.: SURICATA TLS invalid record/traffic | 192.168.128.1 | 08:19:49 to 08:19:49 | `02/08/2022-08:19:49.246486  [**] [1:2230010:1] SURICATA TLS invalid record/traffic [**] [Classification: Generic Protocol Command Decode] [Priority: 3...` |
| 4 | Suricata: Alert - SURICATA TLS invalid record/traffic: SURICATA TLS invalid record/traffic | 192.168.128.1 | 08:19:49 to 08:19:49 | `` |
| 4 | IDS event.: ET INFO Observed DNS Query to .cloud TLD | 10.237.1.238 | 08:27:33 to 08:28:41 | `02/08/2022-08:28:41.953639  [**] [1:2027865:4] ET INFO Observed DNS Query to .cloud TLD [**] [Classification: Potentially Bad Traffic] [Priority: 2] {...` |
| 4 | Suricata: Alert - ET INFO Observed DNS Query to .cloud TLD: ET INFO Observed DNS Query to ... | 10.237.1.238 | 08:27:33 to 08:28:41 | `` |

Your verdict: ______  Why: ______

## 20. test-040

- **Time:** 2022-02-07 11:20:37 UTC
- **Detector and rule:** aminer, aminer:6: AMiner: High entropy in Apache Access request.
- **Host:** 172.26.243.167, file `/var/log/apache2/intranet-access.log`

```
10.182.193.78 - - [07/Feb/2022:11:20:37 +0000] "GET /wp-content/uploads/2022/02/zpinqklqgo-1644232829.6164.php?wp_meta=WyJteXNxbCIsICItdSIsICJ3b3JkcHJlc3MiLCAiLXB0YWlub294M2FlZGVlU2giLCAid29yZHByZXNzX2RiIiwgIi1lIiwgIlwic2VsZWN0ICogZnJvbSB3cF91c2Vyc1wiIl0%3D HTTP/1.1" 200 507957 "-" "python-requests/2.27.1"
```

Other alerts from 10 minutes before to 5 minutes after:

| Times | Rule | Host | First to last | Example |
|---|---|---|---|---|
| 2 | AMiner: High entropy in Apache Access request. | 172.26.243.167 | 11:20:39 to 11:21:03 | `10.182.193.78 - - [07/Feb/2022:11:20:39 +0000] "GET /wp-content/uploads/2022/02/zpinqklqgo-1644232829.6164.php?wp_meta=WyJ3Z2V0IiwgImh0dHBzOi8vZ2l0aHV...` |
| 9 | CMS (WordPress or Joomla) login attempt. | 172.26.243.167 | 11:20:19 to 11:20:19 | `10.182.193.78 - - [07/Feb/2022:11:20:19 +0000] "POST /wp-login.php HTTP/1.1" 200 2675 "https://intranet.hallbrown.wilson.com" "WPScan v3.8.20 (https:/...` |
| 1 | CMS (WordPress or Joomla) brute force attempt. | 172.26.243.167 | 11:20:19 to 11:20:19 | `10.182.193.78 - - [07/Feb/2022:11:20:19 +0000] "POST /wp-login.php HTTP/1.1" 200 2674 "https://intranet.hallbrown.wilson.com" "WPScan v3.8.20 (https:/...` |
| 3183 | AMiner: New request method in Apache Access log. | 172.26.243.167 | 11:19:56 to 11:20:18 | `10.182.193.78 - - [07/Feb/2022:11:20:18 +0000] "HEAD /?author=9 HTTP/1.1" 200 355 "https://intranet.hallbrown.wilson.com" "WPScan v3.8.20 (https://wps...` |
| 181000 | Web server 400 error code. | 172.26.243.167 | 11:10:37 to 11:20:17 | `10.182.193.78 - - [07/Feb/2022:11:20:17 +0000] "HEAD /?attachment_id=75 HTTP/1.1" 404 3340 "https://intranet.hallbrown.wilson.com" "WPScan v3.8.20 (ht...` |
| 13942 | Multiple web server 400 error codes from same source ip. | 172.26.243.167 | 11:10:37 to 11:20:17 | `10.182.193.78 - - [07/Feb/2022:11:20:17 +0000] "HEAD /?attachment_id=83 HTTP/1.1" 404 330 "https://intranet.hallbrown.wilson.com" "WPScan v3.8.20 (htt...` |
| 321 | AMiner: New status code in Apache Access log. | 172.26.243.167 | 11:10:45 to 11:20:15 | `10.182.193.78 - - [07/Feb/2022:11:20:15 +0000] "HEAD /?attachment_id=5 HTTP/1.1" 301 322 "https://intranet.hallbrown.wilson.com" "WPScan v3.8.20 (http...` |
| 558 | AMiner: New event type. | 172.26.243.167 | 11:10:37 to 11:20:14 | `[Mon Feb 07 11:20:14.967089 2022] [negotiation:error] [pid 5867] [client 10.182.193.78:58966] AH00687: Negotiation: discovered file(s) matching reques...` |
| 1110 | AMiner: New characters in Apache Access request. | 172.26.243.167 | 11:10:38 to 11:20:13 | `10.182.193.78 - - [07/Feb/2022:11:20:13 +0000] "HEAD /wp-content/themes/!timthumb.php HTTP/1.1" 404 146 "https://intranet.hallbrown.wilson.com" "WPSca...` |
| 6 | Web server 500 error code (Internal Error). | 172.26.243.167 | 11:20:00 to 11:20:05 | `10.182.193.78 - - [07/Feb/2022:11:20:05 +0000] "GET /wp-content/themes/twentytwentyone/ HTTP/1.1" 500 191 "https://intranet.hallbrown.wilson.com" "WPS...` |

Your verdict: ______  Why: ______
