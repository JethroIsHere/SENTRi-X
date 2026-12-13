# Evaluation questionnaires

These are the blank instruments used for the SENTRi-X evaluation.

- [Expert questionnaire (28 items)](#expert-questionnaire)
- [Student questionnaire (18 items)](#student-questionnaire)

## Expert questionnaire

The 28 prompts below are the administered items, grouped by the nine product-quality characteristics. Each uses a 1–5 agreement rating and allows an evidence or issue comment. The operational explanations cover the Random Forest; the questionnaire mentions RIPPER in EFS03, but RIPPER was experimental, and this item does not establish that the CNN or complete Hybrid was explained.

### Functional Suitability

**EFS01** — All dashboard and API functions required for monitoring, alerting, and explanation are implemented and reachable.

**EFS02** — Alert records contain the data fields required for triage (timestamp, device identity, flow features, model scores).

**EFS03** — XAI outputs (SHAP, LIME, RIPPER) are generated from the active model package, not from stale or placeholder artifacts.

### Performance Efficiency

**EPE01** — Dashboard page loads and API responses meet acceptable timing under expected load (record measured timings as evidence).

**EPE02** — Pi sensor CPU and memory usage stay within bounds during continuous capture.

**EPE03** — The backend ingests the expected flow rate without unbounded queue growth or dropped submissions.

### Compatibility

**ECO01** — Dashboard functions work correctly across the target browsers.

**ECO02** — The sensor-to-backend API contract tolerates version mismatch gracefully (no silent data corruption.

### Interaction Capability

**EIC01** — Critical states (sensor offline, model inactive, stale data) are visually distinct and unmissable.

**EIC02** — Destructive or hard-to-reverse actions (device removal, configuration changes) have confirmation or are recoverable.

**EIC03** — Terminology is consistent across the dashboard, API responses, and documentation.

### Reliability

**ERL01** — The sensor reconnects and resumes capture after a network interruption without manual intervention.

**ERL02** — The backend restarts into a consistent state (no database corruption, configuration preserved).

**ERL03** — Failures are logged with enough detail (timestamp, component, cause) to support diagnosis.

### Security

**ESE01** — API endpoints enforce appropriate access control; administrative actions are not available unauthenticated.

**ESE02** — User-supplied inputs (MAC addresses, device names, configuration values) are validated server-side.

**ESE03** — Credentials and secrets are not hardcoded in tracked code and are not exposed in logs or error messages.

**ESE04** — Significant actions (device add/remove, configuration changes) are attributable through an audit trail.

**ESE05** — Data in transit between sensor and backend is protected at a level appropriate to the deployment.

### Maintainability

**EMA01** — Code is organized into modules with clear responsibilities (sensor, API, XAI, data layer).

**EMA02** — Automated tests cover critical paths (packaging validation, API behavior, sensor logic).

**EMA03** — Site-specific values (IPs, MACs, paths) are externalized to configuration, not hardcoded in tracked code.

### Flexibility

**EFL01** — The system can be installed on a fresh environment by following the documented steps.

**EFL02** — Model packages can be replaced or upgraded without code changes (package activation mechanism).

**EFL03** — Sensor configuration adapts to different network environments through configuration, not code edits.

### Safety

**ESA01** — The sensor operates in monitor-only mode: it does not inject packets or take active response actions on the network.

**ESA02** — Failure of the IDS (sensor or backend) does not disrupt the monitored network's normal traffic.

**ESA03** — Known limitations (synthetic XAI background rows, detection scope, model weaknesses such as CIC-IDS2017 CNN recall) are disclosed in the interface or documentation.

## Student questionnaire

The 18 prompts below concern the demonstrated dashboard tasks. Responses used a five-point agreement scale (1 = strongly disagree; 5 = strongly agree). They describe participants’ experiences; they are not measured response times or detection outcomes.

### Functional Suitability

**FS01** — I could find the monitored device associated with the displayed traffic.

**FS02** — I could retrieve the alert record needed for the assigned task.

**FS03** — The alert details provided the information I needed to describe the displayed event.

### Perceived Response

**PE01** — The pages responded promptly enough for me to complete the assigned tasks.

**PE02** — The status display refreshed promptly after the demonstrated connection change.

**PE03** — Opening an explanation allowed me to continue reviewing the alert without an excessive wait.

### Interaction and Status Clarity

**IC01** — The navigation labels helped me find the required page.

**IC02** — The terms used in the displayed status messages were understandable.

**IC03** — I could tell whether the sensor was connected or unavailable.

**IC04** — I could distinguish live hardware records from simulated records.

**IC05** — The interface made missing or unavailable information clear.

**IC06** — I could complete the assigned dashboard tasks without assistance.

### Explanation Interpretation

**X01** — I could identify which model the displayed explanation was concerned.

**X02** — I could tell whether the displayed information was a local explanation, a reference sample, or general feature importance.

**X03** — The explanation display helped me identify the traffic attributes being highlighted.

**X04** — I understood the limits of what the displayed explanation could establish about the event.

### Record Availability

**RL01** — Previously viewed alert details remained available when I returned to the record.

### Browser Compatibility

**CO01** — The essential dashboard functions worked in the browser assigned for this session.
