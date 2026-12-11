# Brute-force login detector (school project, made-up data only)
# Step 1: make a fake login log with some planted attacks
# Step 2: read the log and flag IP addresses that look like attacks
# Step 3: compare the flags to the real attackers and print a score

import random
from datetime import datetime, timedelta

random.seed(42)   # same seed = same fake log every time

# ---------------- STEP 1: MAKE THE FAKE LOG ----------------
start = datetime(2026, 12, 1, 8, 0, 0)
users = ["alice", "bob", "carol", "dave", "erin", "frank"]
good_ips = []
for i in range(10, 30):
    good_ips.append("192.0.2." + str(i))

events = []   # each event: (time, ip, user, result)

# Normal traffic: 600 logins, about 8% are typos
for i in range(600):
    t = start + timedelta(seconds=random.randint(0, 86400))
    ip = random.choice(good_ips)
    user = random.choice(users)
    if random.random() > 0.08:
        result = "Accepted"
    else:
        result = "Failed"
    events.append((t, ip, user, result))

# Attack 1: fast brute force, 45 guesses on one account, 2 seconds apart
t0 = start + timedelta(hours=3)
for i in range(45):
    events.append((t0 + timedelta(seconds=i * 2), "198.51.100.7", "alice", "Failed"))

# Attack 2: password spraying, 30 failures across all six users
t0 = start + timedelta(hours=11)
for i in range(30):
    events.append((t0 + timedelta(seconds=i * 25), "198.51.100.99", users[i % 6], "Failed"))

# Attack 3: slow and low, 1 guess every 4 minutes
t0 = start + timedelta(hours=15)
for i in range(20):
    events.append((t0 + timedelta(minutes=i * 4), "203.0.113.50", "bob", "Failed"))

# Attack 4: breach, 30 quick failures and then a successful login
t0 = start + timedelta(hours=19)
for i in range(30):
    events.append((t0 + timedelta(seconds=i * 3), "198.51.100.200", "carol", "Failed"))
events.append((t0 + timedelta(seconds=95), "198.51.100.200", "carol", "Accepted"))

events.sort()   # put everything in time order

# Save the log to a file so you can open and look at it
log_file = open("auth.log", "w")
for e in events:
    log_file.write(str(e[0]) + " " + e[3] + " password for " + e[2] + " from " + e[1] + "\n")
log_file.close()
print(len(events), "log lines written to auth.log")

# The real attackers (we know because we planted them)
real_attackers = ["198.51.100.7", "198.51.100.99", "203.0.113.50", "198.51.100.200"]

# ---------------- STEP 2: THE DETECTOR ----------------
BURST_LIMIT = 10      # Rule 1: this many failures from one IP within 60 seconds
SPRAY_USERS = 4       # Rule 2: failures on this many different users within 10 minutes
SUCCESS_LIMIT = 10    # Rule 3: a success after this many failures in 10 minutes

flagged = {}   # ip -> list of reasons

for i in range(len(events)):
    time, ip, user, result = events[i]

    # look back at earlier events from the same IP that were failures
    fails_60s = 0          # failures in the last 60 seconds
    fails_10min = 0        # failures in the last 10 minutes
    users_failed = []      # usernames that failed in the last 10 minutes

    for j in range(i + 1):
        t2, ip2, user2, result2 = events[j]
        if ip2 == ip and result2 == "Failed":
            seconds_ago = (time - t2).total_seconds()
            if seconds_ago <= 600:
                fails_10min = fails_10min + 1
                if user2 not in users_failed:
                    users_failed.append(user2)
            if seconds_ago <= 60:
                fails_60s = fails_60s + 1

    if ip not in flagged:
        flagged[ip] = []

    if result == "Failed":
        if fails_60s >= BURST_LIMIT and "burst" not in flagged[ip]:
            flagged[ip].append("burst")
        if len(users_failed) >= SPRAY_USERS and "spray" not in flagged[ip]:
            flagged[ip].append("spray")
    else:
        if fails_10min >= SUCCESS_LIMIT and "success-after-failures" not in flagged[ip]:
            flagged[ip].append("success-after-failures")

# ---------------- STEP 3: RESULTS ----------------
print()
print("ALERTS:")
caught = 0
false_alarms = 0
for ip in flagged:
    if len(flagged[ip]) > 0:
        print(ip, "->", ", ".join(flagged[ip]))
        if ip in real_attackers:
            caught = caught + 1
        else:
            false_alarms = false_alarms + 1

print()
print("Real attackers:", len(real_attackers))
print("Caught:", caught)
print("False alarms:", false_alarms)
print("Missed:", len(real_attackers) - caught)
for ip in real_attackers:
    if len(flagged.get(ip, [])) == 0:
        print("  missed ->", ip)
