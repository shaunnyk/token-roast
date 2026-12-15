#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "=== [1/6] Checking prerequisites ==="
if [ ! -s /home/ubuntu/.ssh/authorized_keys ]; then
  echo "ERROR: /home/ubuntu/.ssh/authorized_keys is missing or empty. Refusing to disable password auth." >&2
  exit 1
fi
chmod 700 /home/ubuntu/.ssh
chmod 600 /home/ubuntu/.ssh/authorized_keys
chown -R ubuntu:ubuntu /home/ubuntu/.ssh

echo "=== [2/6] Updating OS & installing security/backup packages ==="
sudo timedatectl set-timezone UTC
sudo apt-get update -y
sudo apt-get upgrade -y
sudo apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  gnupg \
  lsb-release \
  ufw \
  fail2ban \
  unattended-upgrades \
  age \
  rclone \
  jq \
  git \
  htop

# Enable unattended security updates (no unexpected auto-reboots)
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

echo "=== [3/6] Hardening SSH (key-only, no root login) ==="
sudo tee /etc/ssh/sshd_config.d/00-tokenroast-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 4
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding local
AllowUsers ubuntu
EOF
sudo chmod 600 /etc/ssh/sshd_config.d/00-tokenroast-hardening.conf
sudo sshd -t
sudo systemctl reload ssh

echo "=== [4/6] Configuring UFW & Fail2ban ==="
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH'
sudo ufw --force enable

sudo tee /etc/fail2ban/jail.d/tokenroast-sshd.local >/dev/null <<'EOF'
[sshd]
enabled = true
backend = systemd
port = ssh
maxretry = 5
findtime = 10m
bantime = 1h
EOF
sudo systemctl enable --now fail2ban
sudo systemctl restart fail2ban

echo "=== [5/6] Configuring 2 GiB swapfile & sysctl ==="
if [ ! -f /swapfile ]; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

sudo tee /etc/sysctl.d/99-tokenroast.conf >/dev/null <<'EOF'
vm.swappiness = 10
net.core.somaxconn = 4096
EOF
sudo sysctl --system >/dev/null

echo "=== [6/6] Installing Docker Engine + Compose plugin & creating dirs ==="
if ! command -v docker >/dev/null 2>&1; then
  sudo install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  sudo chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -y
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

sudo tee /etc/docker/daemon.json >/dev/null <<'EOF'
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "25m",
    "max-file": "3"
  },
  "live-restore": true
}
EOF
sudo systemctl enable --now docker
sudo systemctl restart docker
sudo usermod -aG docker ubuntu

sudo install -d -o ubuntu -g ubuntu -m 0750 /opt/tokenroast
sudo install -d -o root -g root -m 0755 /etc/tokenroast

echo "=== BOOTSTRAP COMPLETE ==="
