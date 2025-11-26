# Forenzní analýza Linux: 

💼 Linux Forensic FIRST-RESPONSE CHECKLIST

(připravené podle toho, co jsme dělaly + best practices z DFIR)

Použiješ to kdykoliv, když je podezření na škodlivou činnost, mazání dat, manipulaci, podezřelé procesy, únik, nebo ex-zaměstnanec „zlobí“.

Dala jsem tam vysvětlení, účel, příkaz a komentář, aby to bylo použitelné prakticky i v noci v panice.

🧨 0) WARNING – NEJDŘÍV: nic nerestartovat

Restart by smazal RAM artefakty, /dev/shm, a zavřel deleted soubory.
Pokračovat bez rebootu!

🧭 1) Síťová forenzní analýza
✔ Aktivní spojení (TCP/UDP)
ss -tupna > ss_connections.txt


Nejlepší moderní náhrada netstat. Najde reverse shells, neobvyklé porty, PIDy.

✔ Starší metoda
netstat -tulpen > netstat.txt


Kompatibilní, když ss není k dispozici.

📜 2) Procesy a strom procesů
✔ Kompletní procesní strom
ps auxwf > ps_tree.txt


Hledáme: netcat, python -c reverse shell, suspicious child processes, zombie procesy, root shell bez terminálu.

🔥 3) Otevřené, ale smazané soubory (high value artefact!)
lsof | grep deleted > deleted_open_files.txt


Pokud útočník smazal logy/soubory, proces je stále drží otevřené → dá se zrekonstruovat obsah.

🐳 4) Docker forenzika (pokud jde o Docker incident)
✔ Události kontejnerů
docker events --since "72h" > docker_events.txt


Ukáže start/stop/delete kontejnerů.

✔ Logy kontejnerů
journalctl -u docker > docker_journal.txt

✔ Všechny kontejnery vč. smazaných
docker ps -a > docker_ps_all.txt
docker images -a > docker_images_all.txt

🔧 5) Logy
✔ auth.log
cp /var/log/auth.log authlog_copy.log


Hledáme:

neúspěšné loginy

nové SSH klíče

sudo eskalace

přihlášení v neobvyklé době

✔ syslog
cp /var/log/syslog syslog_copy.log

✔ journal (celý)
journalctl --since "3 days ago" > journal_3d.log

🧰 6) Uživatelská historie (příkazy)
✔ Historie všech uživatelů
for u in /home/*; do echo "=== $u ==="; cat $u/.bash_history 2>/dev/null; done > bash_histories.txt

✔ Kořenový uživatel
cat /root/.bash_history >> bash_histories.txt


Pozor: pokud uživatel mazal historii, dá se to poznat podle anomálií v timestampu nebo prázdného souboru.

🕳️ 7) Kontrola crontabů a persistence
✔ Crontab všech uživatelů
for user in $(cut -f1 -d: /etc/passwd); do echo "=== $user ==="; crontab -u $user -l 2>/dev/null; done > cron_all.txt


Útočníci často přidávají persistence přes cron.

✔ Systemd timers (skryté persistence)
systemctl list-timers --all > systemd_timers.txt

✔ Systemd služby (enabled = přežívá restart)
systemctl list-unit-files --type=service | grep enabled > systemd_enabled.txt

🔑 8) SSH forenzika
✔ authorized_keys všech uživatelů
grep -R "ssh-" /home/*/.ssh/ > ssh_keys.txt
grep -R "ssh-" /root/.ssh/ >> ssh_keys.txt

✔ Nové nebo podezřelé přístupy
grep -i "Accepted" /var/log/auth.log | tail -n 50
grep -i "Failed" /var/log/auth.log | tail -n 50

🧬 9) Kontrola změn v konfiguracích a systémových souborech
✔ Soubory změněné v /etc poslední dny
find /etc -type f -mtime -3 -ls > etc_recent_changes.txt

✔ Nové SUID binárky (privilege escalation red flag)
find / -perm -4000 -type f 2>/dev/null > suid_list.txt

🔍 10) Hledání podezřelých souborů, skriptů, rootkitů
✔ Nedávné změny v celém systému (pozor – obsáhlé)
find / -mtime -2 -ls 2>/dev/null > recent_changes_48h.txt

✔ Rootkit quick check (ne 100% spolehlivé, ale dobré pro baseline)
chkrootkit > chkrootkit.log 2>&1
rkhunter --check --sk > rkhunter.log 2>&1

🎯 11) Uložení systémového stavu
✔ informace o systému a kerneli
uname -a > system_info.txt
dmidecode > hardware_info.txt

🗄️ 12) Archivace důkazů

Všechny soubory uložit do forenzního balíku:

tar czf forensics_$(hostname)_$(date +"%Y%m%d").tar.gz \
*.txt *.log

🟢 BONUS: „Rychlá verze“ checklistu (když máš jen 5 minut)
ss -tupna
ps auxwf
lsof | grep deleted
journalctl --since "1 hour"
grep -i "Accepted" /var/log/auth.log
docker events --since "24h"
find /etc -mtime -1 -ls
<img width="730" height="2610" alt="image" src="https://github.com/user-attachments/assets/72839b9f-4ed5-459d-8c01-ce263c633839" />
