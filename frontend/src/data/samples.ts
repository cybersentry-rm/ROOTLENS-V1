import type { TextInput } from '../lib/localAnalysis'

export interface IncidentSample {
  id: string
  title: string
  subtitle: string
  label: string
  files: TextInput[]
  accent: 'red' | 'amber' | 'cyan'
}

const linuxAuth = [
  '2026-11-28T08:13:02Z edge-auth-01 sshd[18142]: Failed password for invalid user admin from 198.51.100.27 port 51021 ssh2',
  '2026-11-28T08:13:08Z edge-auth-01 sshd[18148]: Failed password for invalid user admin from 198.51.100.27 port 51024 ssh2',
  '2026-11-28T08:13:14Z edge-auth-01 sshd[18152]: Failed password for invalid user admin from 198.51.100.27 port 51026 ssh2',
  '2026-11-28T08:13:21Z edge-auth-01 sshd[18158]: Failed password for root from 198.51.100.27 port 51029 ssh2',
  '2026-11-28T08:13:27Z edge-auth-01 sshd[18163]: Failed password for invalid user deploy from 198.51.100.27 port 51033 ssh2',
  '2026-11-28T08:13:34Z edge-auth-01 sshd[18169]: Failed password for deploy from 198.51.100.27 port 51038 ssh2',
  '2026-11-28T08:13:41Z edge-auth-01 sshd[18174]: Failed password for invalid user admin from 198.51.100.27 port 51042 ssh2',
  '2026-11-28T08:13:49Z edge-auth-01 sshd[18179]: Failed password for root from 198.51.100.27 port 51045 ssh2',
  '2026-11-28T08:14:02Z edge-auth-01 sshd[18188]: Accepted password for deploy from 198.51.100.27 port 51051 ssh2',
  '2026-11-28T08:14:03Z edge-auth-01 sshd[18188]: pam_unix(sshd:session): session opened for user deploy',
  '2026-11-28T08:14:08Z edge-auth-01 sudo[18202]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/id',
  '2026-11-28T08:14:09Z edge-auth-01 sudo[18202]: pam_unix(sudo:session): session opened for user root by deploy',
  '2026-11-28T08:15:12Z edge-auth-01 sshd[18241]: Failed password for root from 203.0.113.44 port 60110 ssh2',
  '2026-11-28T08:15:18Z edge-auth-01 sshd[18248]: Failed password for root from 203.0.113.44 port 60112 ssh2',
  '2026-11-28T08:16:00Z edge-auth-01 sshd[18277]: Accepted publickey for monitor from 10.20.4.18 port 44012 ssh2',
  '2026-11-28T08:17:21Z edge-auth-01 sshd[18310]: pam_unix(sshd:session): session closed for user monitor',
  '2026-11-28T08:18:02Z edge-auth-01 sshd[18342]: Failed password for invalid user test from 203.0.113.44 port 60119 ssh2',
  '2026-11-28T08:18:20Z edge-auth-01 sshd[18359]: Connection closed by 203.0.113.44 port 60121 [preauth]',
  '2026-11-28T08:19:04Z edge-auth-01 sshd[18391]: Accepted publickey for backup from 10.20.4.22 port 44101 ssh2',
  '2026-11-28T08:20:15Z edge-auth-01 sshd[18422]: pam_unix(sshd:session): session closed for user backup',
  '2026-11-28T08:21:02Z edge-auth-01 sshd[18457]: Failed password for root from 192.0.2.61 port 41032 ssh2',
  '2026-11-28T08:21:11Z edge-auth-01 sshd[18466]: Failed password for root from 192.0.2.61 port 41035 ssh2',
  '2026-11-28T08:22:05Z edge-auth-01 sshd[18501]: Accepted publickey for deploy from 10.20.4.11 port 45001 ssh2',
  '2026-11-28T08:22:08Z edge-auth-01 sshd[18501]: pam_unix(sshd:session): session opened for user deploy',
  '2026-11-28T08:23:48Z edge-auth-01 sshd[18576]: pam_unix(sshd:session): session closed for user deploy',
]

const windowsSecurity = [
  'TimeCreated,EventID,Computer,SubjectUserName,TargetUserName,IpAddress,Message',
  '2026-11-28T09:00:02Z,4625,WIN-APP-07,-,svc-backup,203.0.113.90,An account failed to log on',
  '2026-11-28T09:00:07Z,4625,WIN-APP-07,-,svc-backup,203.0.113.90,An account failed to log on',
  '2026-11-28T09:00:12Z,4625,WIN-APP-07,-,svc-backup,203.0.113.90,An account failed to log on',
  '2026-11-28T09:00:18Z,4625,WIN-APP-07,-,svc-backup,203.0.113.90,An account failed to log on',
  '2026-11-28T09:00:25Z,4625,WIN-APP-07,-,svc-backup,203.0.113.90,An account failed to log on',
  '2026-11-28T09:01:02Z,4624,WIN-APP-07,svc-backup,svc-backup,203.0.113.90,An account was successfully logged on',
  '2026-11-28T09:01:04Z,4672,WIN-APP-07,svc-backup,svc-backup,203.0.113.90,Special privileges assigned to new logon',
  '2026-11-28T09:03:10Z,4634,WIN-APP-07,svc-backup,svc-backup,,An account was logged off',
  '2026-11-28T09:05:11Z,4625,WIN-APP-07,-,guest,198.51.100.71,An account failed to log on',
  '2026-11-28T09:05:15Z,4625,WIN-APP-07,-,guest,198.51.100.71,An account failed to log on',
  '2026-11-28T09:07:22Z,4624,WIN-APP-07,svc-monitor,svc-monitor,10.10.8.12,An account was successfully logged on',
  '2026-11-28T09:09:44Z,4634,WIN-APP-07,svc-monitor,svc-monitor,,An account was logged off',
  '2026-11-28T09:12:06Z,4625,WIN-APP-07,-,administrator,198.51.100.71,An account failed to log on',
  '2026-11-28T09:14:09Z,4672,WIN-APP-07,svc-deploy,svc-deploy,10.10.8.20,Special privileges assigned to new logon',
  '2026-11-28T09:16:13Z,4634,WIN-APP-07,svc-deploy,svc-deploy,,An account was logged off',
]

const nginxAccess = [
  '2026-11-28T10:42:00Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=200 request_time=0.042',
  '2026-11-28T10:42:08Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=200 request_time=0.081',
  '2026-11-28T10:43:01Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=504 request_time=30.002 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:08Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.004 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:15Z web-01 nginx[2711]: client=10.4.1.22 request="POST /api/v1/checkout" status=504 request_time=30.007 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:22Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.001 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:31Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=504 request_time=30.009 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:40Z web-01 nginx[2711]: client=10.4.1.22 request="POST /api/v1/checkout" status=504 request_time=30.006 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:48Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.003 upstream=10.4.2.15:8080',
  '2026-11-28T10:43:55Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=504 request_time=30.002 upstream=10.4.2.15:8080',
  '2026-11-28T10:44:04Z web-01 nginx[2711]: client=10.4.1.22 request="POST /api/v1/checkout" status=504 request_time=30.008 upstream=10.4.2.15:8080',
  '2026-11-28T10:44:11Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.005 upstream=10.4.2.15:8080',
  '2026-11-28T10:44:19Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=504 request_time=30.006 upstream=10.4.2.15:8080',
  '2026-11-28T10:44:28Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.010 upstream=10.4.2.15:8080',
  '2026-11-28T10:44:37Z web-01 nginx[2711]: client=10.4.1.22 request="POST /api/v1/checkout" status=504 request_time=30.011 upstream=10.4.2.15:8080',
  '2026-11-28T10:44:45Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=504 request_time=30.012 upstream=10.4.2.15:8080',
  '2026-11-28T10:45:02Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.014 upstream=10.4.2.15:8080',
  '2026-11-28T10:45:11Z web-01 nginx[2711]: client=10.4.1.22 request="POST /api/v1/checkout" status=504 request_time=30.012 upstream=10.4.2.15:8080',
  '2026-11-28T10:45:18Z web-01 nginx[2711]: client=10.4.1.12 request="GET /api/v1/search" status=504 request_time=30.019 upstream=10.4.2.15:8080',
  '2026-11-28T10:45:26Z web-01 nginx[2711]: client=10.4.1.18 request="GET /api/v1/orders" status=504 request_time=30.015 upstream=10.4.2.15:8080',
]

const systemLogs = [
  '2026-11-28T10:44:40Z web-01 kernel: Memory cgroup out of memory: Killed process 2864 (python3) total-vm:4189212kB',
  '2026-11-28T10:44:41Z web-01 systemd[1]: api-worker.service: Main process exited, code=killed, status=9/KILL',
  '2026-11-28T10:44:42Z web-01 systemd[1]: api-worker.service: Failed with result "oom-kill".',
  '2026-11-28T10:45:05Z web-01 kernel: Memory pressure recovered after worker termination',
  '2026-11-28T10:46:14Z web-01 systemd[1]: api-worker.service: Scheduled restart job, restart counter is at 1.',
  '2026-11-28T10:46:16Z web-01 systemd[1]: Started api-worker.service.',
]

export const incidentSamples: IncidentSample[] = [
  {
    id: 'linux-auth',
    title: 'Linux SSH Brute-Force',
    subtitle: 'auth.log · Auth Compromise Chain',
    label: 'LINUX / AUTH',
    files: [{ name: 'auth.log', text: linuxAuth.join('\n') }],
    accent: 'red',
  },
  {
    id: 'windows-privilege',
    title: 'Windows Privilege Escalation',
    subtitle: 'Security Event CSV · 4625 → 4624 → 4672',
    label: 'WINDOWS / SECURITY',
    files: [{ name: 'security-events.csv', text: windowsSecurity.join('\n') }],
    accent: 'amber',
  },
  {
    id: 'nginx-oom',
    title: 'Nginx 504 & OOM Crash',
    subtitle: 'Access + system logs · Resource exhaustion chain',
    label: 'NGINX / SYSTEM',
    files: [
      { name: 'nginx-access.log', text: nginxAccess.join('\n') },
      { name: 'syslog.log', text: systemLogs.join('\n') },
    ],
    accent: 'cyan',
  },
]
