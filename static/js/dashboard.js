
function updateMitreStats(stats) {

    if (!stats) return;

    document.getElementById(
        "mitreMapped"
    ).textContent = stats.mapped;

    document.getElementById(
        "mitreTechniques"
    ).textContent = stats.unique_techniques;

    document.getElementById(
        "mitreTactics"
    ).textContent = stats.unique_tactics;

    document.getElementById(
        "mitreUnmapped"
    ).textContent = stats.unmapped;

    document.getElementById(
        "mitreCoverage"
    ).textContent = stats.coverage + "%";

    document.getElementById(
        "mitreProgress"
    ).value = stats.coverage;
}


function updateMitreCell(row, alert) {

    const cell = row.cells[6];

    cell.replaceChildren();

    row.dataset.mapping = alert.mitre_id
        ? "mapped"
        : "unmapped";

    if (!alert.mitre_id) {
        cell.textContent = "—";
        return;
    }

    const link = document.createElement("a");

    link.href =
        "https://attack.mitre.org/techniques/" +
        alert.mitre_id.replace(".", "/") + "/";

    link.textContent = alert.mitre_id;
    link.className = "mitre-link";
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.title = alert.mitre_technique;

    const technique = document.createElement("div");

    technique.className = "mitre-description";
    technique.textContent = alert.mitre_technique;

    const tactic = document.createElement("div");

    tactic.className = "mitre-description";
    tactic.textContent = alert.mitre_tactic;

    cell.appendChild(link);
    cell.appendChild(technique);
    cell.appendChild(tactic);
}



const severityFilter = document.getElementById("severityFilter");
const statusFilter = document.getElementById("statusFilter");
const ipSearch = document.getElementById("ipSearch");
const alertTable = document.getElementById("alertTable");

const REFRESH_INTERVAL = 5000;

let refreshInProgress = false;


// Combined search and filters

function filterAlerts() {

    const severity = severityFilter.value;
    const status = statusFilter.value;
    const search = ipSearch.value.trim().toLowerCase();

    const mapping = document.getElementById(
        "mitreFilter"
    ).value;

    alertTable.querySelectorAll(
        "tr[data-alert-id]"
    ).forEach(row => {

        const matchesSeverity =
            severity === "all" ||
            row.dataset.severity === severity;

        const matchesStatus =
            status === "all" ||
            row.dataset.status === status;

        const mappingStatus =
            row.cells[6].querySelector("a")
                ? "mapped"
                : "unmapped";

        const matchesMapping =
            mapping === "all" ||
            mappingStatus === mapping;

        const matchesSearch = [
            row.cells[2].textContent,
            row.cells[3].textContent,
            row.cells[6].textContent
        ].join(" ").toLowerCase().includes(search);

        row.style.display =
            matchesSeverity &&
            matchesStatus &&
            matchesMapping &&
            matchesSearch
                ? ""
                : "none";
    });
}

function searchAlerts() {
    filterAlerts();
}


// Update dashboard counters
function updateCounters(counts) {

    Object.entries(counts).forEach(([key, value]) => {

        const element = document.getElementById("count-" + key);

        if (element) {
            element.textContent = value;
        }
    });
}


// Create a new alert row
function createAlertRow(alert) {

    const row = document.createElement("tr");

    row.dataset.alertId = alert.id;

    for (let i = 0; i < 9; i++) {
        row.insertCell();
    }

    const badge = document.createElement("span");
    row.cells[5].appendChild(badge);

    const form = document.createElement("form");

    form.method = "POST";
    form.action = `/alert/${alert.id}/status`;

    const select = document.createElement("select");

    select.name = "status";

    ["New", "Investigating", "Resolved"].forEach(status => {

        const option = document.createElement("option");

        option.value = status;
        option.textContent = status;

        select.appendChild(option);
    });

    select.value = alert.status;

    const button = document.createElement("button");

    button.type = "submit";
    button.textContent = "Update";

    form.appendChild(select);
    form.appendChild(button);

    row.cells[8].appendChild(form);

    updateAlertRow(row, alert);

    return row;
}


// Update an existing alert row
function updateAlertRow(row, alert) {

    const previousStatus = row.dataset.status;

    row.dataset.severity = alert.severity;
    row.dataset.status = alert.status;

    row.cells[0].textContent = alert.first_seen;
    row.cells[1].textContent = alert.last_seen;
    row.cells[2].textContent = alert.event;
    row.cells[3].textContent = alert.source;
    row.cells[4].textContent = alert.count;

    const badge = row.cells[5].querySelector("span");

    badge.className = "badge " + alert.severity.toLowerCase();
    badge.textContent = alert.severity;

    
    updateMitreCell(row, alert);
    row.cells[7].textContent = alert.status;
    

    const select = row.querySelector('select[name="status"]');

    // Preserve an analyst's unsaved selection
    if (
        select &&
        document.activeElement !== select &&
        (
            previousStatus === undefined ||
            select.value === previousStatus
        )
    ) {
        select.value = alert.status;
    }
}


// Synchronize alert table
function updateAlertTable(alerts) {

    const existingRows = new Map();

    alertTable.querySelectorAll("tr[data-alert-id]").forEach(row => {
        existingRows.set(row.dataset.alertId, row);
    });

    alertTable.querySelectorAll("tr:not([data-alert-id])")
        .forEach(row => row.remove());

    const activeIds = new Set();

    alerts.forEach((alert, index) => {

        const id = String(alert.id);

        activeIds.add(id);

        let row = existingRows.get(id);

        if (row) {
            updateAlertRow(row, alert);
        } else {
            row = createAlertRow(alert);
        }

        const currentRow = alertTable.children[index];

        if (currentRow !== row) {

            // Avoid moving a row while its form is being used
            if (!row.contains(document.activeElement)) {
                alertTable.insertBefore(row, currentRow || null);
            }
        }
    });

    existingRows.forEach((row, id) => {

        if (!activeIds.has(id)) {
            row.remove();
        }
    });

    if (alerts.length === 0) {

        const row = alertTable.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 9;
        cell.className = "empty";
        cell.textContent = "No security alerts found.";
    }

    filterAlerts();
}


// Fetch updated security data
async function refreshDashboard() {

    if (refreshInProgress) {
        return;
    }

    refreshInProgress = true;

    try {

        const response = await fetch("/api/alerts", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("HTTP error: " + response.status);
        }

        const data = await response.json();

        
        updateCounters(data.counts);
        updateMitreStats(data.mitre_stats);
    
        updateAlertTable(data.alerts);

    } catch (error) {

        console.error("Dashboard update failed:", error);

    } finally {

        refreshInProgress = false;
    }
}


// Register filter events
severityFilter.addEventListener("change", filterAlerts);
statusFilter.addEventListener("change", filterAlerts);


// Start automatic updates
refreshDashboard();

setInterval(refreshDashboard, REFRESH_INTERVAL);

console.log("ThreadWatch live dashboard enabled");

document.getElementById("mitreFilter")
    .addEventListener("change", filterAlerts);

filterAlerts();
