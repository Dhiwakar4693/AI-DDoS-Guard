import sqlite3, os, json

DEFAULT_DB = "/tmp/guard_events.sqlite3" if os.getenv("VERCEL") else "guard_events.sqlite3"
DB = os.getenv("DB_PATH", DEFAULT_DB)

# Ensure custom database paths and the Vercel /tmp directory are available.
db_directory = os.path.dirname(os.path.abspath(DB))
if db_directory:
    os.makedirs(db_directory, exist_ok=True)

def conn():
 c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;return c
def init_db():
 with conn() as c:c.execute("""CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,timestamp TEXT,ip TEXT,path TEXT,event_type TEXT,referrer TEXT,user_agent TEXT,requests_per_minute INTEGER,requests_per_second_est REAL,anomaly INTEGER,severity TEXT,ml_status TEXT,ml_score REAL,reasons TEXT)""")
def save_event(e):
 with conn() as c:c.execute("INSERT INTO events(timestamp,ip,path,event_type,referrer,user_agent,requests_per_minute,requests_per_second_est,anomaly,severity,ml_status,ml_score,reasons) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",(e["timestamp"],e["ip"],e["path"],e["event_type"],e["referrer"],e["user_agent"],e["requests_per_minute"],e["requests_per_second_est"],int(e["anomaly"]),e["severity"],e["ml_status"],e["ml_score"],json.dumps(e["reasons"])))
def list_events(n):
 with conn() as c:rows=c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?",(n,)).fetchall()
 out=[]
 for r in rows:
  d=dict(r);d["anomaly"]=bool(d["anomaly"]);d["reasons"]=json.loads(d["reasons"]);out.append(d)
 return out
def stats():
 with conn() as c:
  total=c.execute("SELECT COUNT(*) FROM events").fetchone()[0];bad=c.execute("SELECT COUNT(*) FROM events WHERE anomaly=1").fetchone()[0];ips=c.execute("SELECT COUNT(DISTINCT ip) FROM events").fetchone()[0]
 return {"total_entries":total,"suspicious_entries":bad,"unique_source_ips":ips}
def recent_features(n):
 with conn() as c:rows=c.execute("SELECT requests_per_minute,requests_per_second_est,LENGTH(path) path_length FROM events ORDER BY id DESC LIMIT ?",(n,)).fetchall()
 return [dict(x) for x in rows]
