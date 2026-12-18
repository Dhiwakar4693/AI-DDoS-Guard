
const $ = x => document.getElementById(x);

let token = "";
let refreshTimer = null;
let loading = false;

const h = () => ({
    Authorization: "Bearer " + token
});

const esc = x => String(x ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
}[c]));

async function load() {

    if (!token || loading) return;

    loading = true;

    try {

        const [s, e, m] = await Promise.all([
            fetch("/api/admin/stats", {
                headers: h(),
                cache: "no-store"
            }),

            fetch("/api/admin/events", {
                headers: h(),
                cache: "no-store"
            }),

            fetch("/api/admin/model", {
                headers: h(),
                cache: "no-store"
            })
        ]);

        if (!s.ok || !e.ok || !m.ok) {
            throw Error("Authentication failed or server unavailable");
        }

        const a = await s.json();
        const ev = await e.json();
        const mo = await m.json();

        // Update statistics
        $("total").textContent = a.total_entries;
        $("bad").textContent = a.suspicious_entries;
        $("ips").textContent = a.unique_source_ips;
        $("model").textContent = mo.state;

        // Update recent visitor entries
        $("rows").innerHTML = ev.map(x => `
            <tr>
                <td>${esc(new Date(x.timestamp).toLocaleString())}</td>
                <td>${esc(x.ip)}</td>
                <td>${esc(x.path)}</td>
                <td>${x.anomaly ? "SUSPICIOUS" : "NORMAL"}</td>
                <td>${esc((x.reasons || []).join("; "))}</td>
            </tr>
        `).join("") ||
        "<tr><td colspan='5'>No events yet</td></tr>";

        $("msg").textContent =
            "Connected • Last updated: " +
            new Date().toLocaleTimeString();

    } catch (error) {

        $("msg").textContent = "Update failed: " + error.message;

    } finally {

        loading = false;

    }
}

// Connect admin dashboard
$("connect").onclick = async () => {

    token = $("token").value.trim();

    if (!token) {
        $("msg").textContent = "Enter admin token.";
        return;
    }

    clearInterval(refreshTimer);
    refreshTimer = null;

    await load();

    if ($("msg").textContent.startsWith("Connected")) {

        // Automatically refresh every 3 seconds
        refreshTimer = setInterval(load, 3000);

    }
};

// Train ML model
$("train").onclick = async () => {

    if (!token) {
        $("trainmsg").textContent = "Connect admin first.";
        return;
    }

    try {

        $("trainmsg").textContent = "Training model...";

        const r = await fetch("/api/admin/train", {
            method: "POST",
            headers: h()
        });

        const d = await r.json();

        $("trainmsg").textContent =
            d.message || (r.ok ? "Training completed." : "Training failed.");

        if (r.ok) {
            await load();
        }

    } catch (error) {

        $("trainmsg").textContent = error.message;

    }
};
