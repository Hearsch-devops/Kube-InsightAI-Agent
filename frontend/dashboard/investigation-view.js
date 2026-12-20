/* Batch 4 Phase 4E — Shared DOM-only Investigation Experience Renderer.
 * Zero innerHTML: all Kubernetes evidence, errors, and LLM output render strictly as textContent.
 * Exposes window.KubeInvestigationView = { renderInvestigationExperience, navigateToInvestigationRef, clearInvestigationState }.
 */
(function (global) {
    "use strict";

    const MAX_CACHE = 5;
    const _cache = new Map();
    const _ALLOWED_STATUSES = new Set([
        "pending", "running", "completed", "partial", "empty", "skipped",
        "failed", "unavailable", "collected", "error", "likely", "incomplete",
        "unsupported", "conflicting"
    ]);
    const _STAGE_META = [
        ["question", "Question"],
        ["intent", "Intent"],
        ["planning", "Plan"],
        ["execution", "Execute"],
        ["evidence", "Evidence"],
        ["assessment", "Assess"],
        ["rca", "RCA"],
        ["final_answer", "Answer"]
    ];
    const _STAGE_TARGETS = {
        question: "timeline",
        intent: "timeline",
        planning: "timeline",
        execution: "timeline",
        evidence: "evidence",
        assessment: "rca",
        rca: "rca",
        final_answer: "answer"
    };

    function safeStatus(raw) {
        const s = String(raw || "unavailable").toLowerCase();
        return _ALLOWED_STATUSES.has(s) ? s : "unavailable";
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function badge(text, cls) {
        return el("span", `inv-badge ${cls}`, text);
    }

    function storeCache(invId, entry) {
        if (!invId) return;
        if (_cache.has(invId)) _cache.delete(invId);
        _cache.set(invId, entry);
        while (_cache.size > MAX_CACHE) {
            const oldest = _cache.keys().next().value;
            _cache.delete(oldest);
        }
    }

    function clearInvestigationState(investigationId) {
        if (investigationId) {
            _cache.delete(investigationId);
        } else {
            _cache.clear();
        }
    }

    function clearHistoricalIncidentState(rootEl) {
        const scope = rootEl && typeof rootEl.querySelectorAll === "function" ? rootEl : document;
        if (!scope || typeof scope.querySelectorAll !== "function") return;
        const panels = scope.querySelectorAll('[data-inv-section="related-incidents"]');
        for (const panel of panels) {
            if (panel && panel.parentNode) {
                panel.parentNode.removeChild(panel);
            }
        }
    }

    function temporaryHighlight(node) {
        if (!node) return;
        node.classList.add("inv-highlight");
        setTimeout(() => node.classList.remove("inv-highlight"), 2200);
    }

    function navigateToInvestigationRef(investigationId, refId) {
        if (!investigationId || !refId) return false;
        const entry = _cache.get(investigationId);
        if (!entry || !entry.containerEl) return false;
        const targets = entry.containerEl.querySelectorAll("[data-ev-ref]");
        for (const node of targets) {
            if (
                node.getAttribute("data-investigation-id") === investigationId &&
                node.getAttribute("data-ev-ref") === refId
            ) {
                const details = node.querySelector("details");
                if (details) details.open = true;
                node.scrollIntoView({ behavior: "smooth", block: "center" });
                temporaryHighlight(node);
                return true;
            }
        }
        return false;
    }

    function navigateToSection(containerEl, invId, sectionKey) {
        const target = containerEl.querySelector(
            `[data-investigation-id="${invId}"][data-inv-section="${sectionKey}"]`
        );
        if (!target) return false;
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        temporaryHighlight(target);
        return true;
    }

    function makeRefButton(ref, invId, isInvalid) {
        const btn = el("button", isInvalid ? "inv-ref-pill inv-ref-pill-invalid" : "inv-ref-pill", ref);
        btn.type = "button";
        if (isInvalid) {
            btn.disabled = true;
            btn.title = "Invalid or unresolvable evidence reference";
        } else {
            btn.dataset.action = "jump-ref";
            btn.dataset.investigationId = invId;
            btn.dataset.refId = ref;
        }
        return btn;
    }

    function renderTraceRail(trace, invId) {
        if (!trace || !trace.stage_status) return null;
        const rail = el("nav", "trace-rail");
        rail.setAttribute("aria-label", "Investigation Lifecycle Trace");
        rail.dataset.investigationId = invId;
        _STAGE_META.forEach(([key, label], idx) => {
            const st = safeStatus(trace.stage_status[key]);
            const btn = el("button", "trace-step-btn");
            btn.type = "button";
            btn.dataset.action = "jump-section";
            btn.dataset.investigationId = invId;
            btn.dataset.sectionKey = _STAGE_TARGETS[key] || "timeline";
            const dot = el("span", `trace-dot status-${st}`);
            dot.setAttribute("aria-hidden", "true");
            btn.appendChild(dot);
            btn.appendChild(el("span", "", `${label} (${st})`));
            rail.appendChild(btn);
            if (idx < _STAGE_META.length - 1) {
                rail.appendChild(el("span", "trace-arrow", "→"));
            }
        });
        return rail;
    }

    function renderExplainableRca(rca, invId) {
        const card = el("section", "rca-card");
        card.setAttribute("aria-label", "Explainable Root Cause Analysis");
        card.dataset.investigationId = invId;
        card.dataset.invSection = "rca";

        const head = el("div", "inv-card-header");
        head.appendChild(el("h3", "inv-card-title", "Explainable RCA"));
        const meta = el("div", "inv-meta-row");
        meta.appendChild(badge("Provisional", "inv-badge-status-partial"));
        head.appendChild(meta);
        card.appendChild(head);

        if (!rca || (!Array.isArray(rca.observations) && !Array.isArray(rca.hypotheses))) {
            card.appendChild(el("p", "inv-empty", "Structured Explainable RCA data is unavailable for this response."));
            return card;
        }

        if (Array.isArray(rca.limitations) && rca.limitations.length > 0) {
            card.appendChild(el("p", "inv-note", rca.limitations.join(" ")));
        }

        if (Array.isArray(rca.observations) && rca.observations.length > 0) {
            card.appendChild(el("h4", "rca-subheading", "Observed Facts"));
            const grid = el("div", "rca-grid");
            rca.observations.forEach(obs => {
                const box = el("div", "rca-box");
                const title = el("div", "rca-box-title");
                title.appendChild(el("span", "", `${obs.observation_id || "O"} — ${obs.source || "evidence"}`));
                title.appendChild(badge(safeStatus(obs.status), `inv-badge-status-${safeStatus(obs.status)}`));
                box.appendChild(title);
                box.appendChild(el("p", "inv-item-desc", obs.description || ""));
                if (Array.isArray(obs.evidence_refs) && obs.evidence_refs.length > 0) {
                    const rw = el("div", "inv-refs");
                    obs.evidence_refs.forEach(r => rw.appendChild(makeRefButton(r, invId, false)));
                    box.appendChild(rw);
                }
                grid.appendChild(box);
            });
            card.appendChild(grid);
        }

        if (Array.isArray(rca.hypotheses) && rca.hypotheses.length > 0) {
            card.appendChild(el("h4", "rca-subheading", "Hypotheses (Provisional)"));
            const grid = el("div", "rca-grid");
            rca.hypotheses.forEach(hyp => {
                const box = el("div", "rca-box");
                const title = el("div", "rca-box-title");
                title.appendChild(el("span", "", hyp.hypothesis_id || "H"));
                title.appendChild(badge(safeStatus(hyp.status), `inv-badge-status-${safeStatus(hyp.status)}`));
                box.appendChild(title);
                box.appendChild(el("p", "inv-item-desc", hyp.description || ""));

                const confRow = el("div", "rca-conf-row");
                confRow.appendChild(badge(`Collection: ${hyp.collection_confidence || "low"}`, "inv-badge-kind"));
                confRow.appendChild(badge(`Causal: ${hyp.causal_confidence || "low"}`, "inv-badge-status-partial"));
                box.appendChild(confRow);

                const addBucket = (lbl, refs, isInvalid) => {
                    if (!Array.isArray(refs) || refs.length === 0) return;
                    const row = el("div", "inv-refs");
                    row.appendChild(el("span", "inv-timing", `${lbl}: `));
                    refs.forEach(r => row.appendChild(makeRefButton(r, invId, isInvalid)));
                    box.appendChild(row);
                };
                addBucket("Supporting (LLM)", hyp.supporting_refs, false);
                addBucket("Contradicting (LLM)", hyp.contradicting_refs, false);
                addBucket("Unclassified", hyp.unclassified_refs, false);

                if (Array.isArray(hyp.unresolved_requirements) && hyp.unresolved_requirements.length > 0) {
                    const ul = el("ul", "rca-list");
                    hyp.unresolved_requirements.forEach(u => ul.appendChild(el("li", "", u)));
                    box.appendChild(ul);
                }
                grid.appendChild(box);
            });
            card.appendChild(grid);
        }

        if (Array.isArray(rca.invalid_cited_refs) && rca.invalid_cited_refs.length > 0) {
            const rw = el("div", "inv-refs");
            rw.appendChild(el("span", "inv-timing", "Invalid cited refs excluded: "));
            rca.invalid_cited_refs.forEach(r => rw.appendChild(makeRefButton(r, invId, true)));
            card.appendChild(rw);
        }

        return card;
    }

    function renderTimeline(timeline, invId) {
        const card = el("section", "inv-timeline-card");
        card.setAttribute("aria-label", "Investigation Timeline");
        card.dataset.investigationId = invId;
        card.dataset.invSection = "timeline";

        const head = el("div", "inv-card-header");
        head.appendChild(el("h3", "inv-card-title", "Investigation Timeline"));
        const meta = el("div", "inv-meta-row");
        if (timeline && timeline.status) {
            const st = safeStatus(timeline.status);
            meta.appendChild(badge(st, `inv-badge-status-${st}`));
        }
        head.appendChild(meta);
        card.appendChild(head);

        if (!timeline || !Array.isArray(timeline.events) || timeline.events.length === 0) {
            card.appendChild(el("p", "inv-empty", "No investigation timeline is available for this response."));
            return card;
        }

        const ol = el("ol", "inv-timeline-list");
        timeline.events.forEach(ev => {
            const st = safeStatus(ev.status);
            const li = el("li", `inv-timeline-item status-${st}`);
            const h = el("div", "inv-item-head");
            h.appendChild(el("span", "inv-item-label", `${ev.sequence || ""}. ${ev.label || ev.stage || "Step"}`.trim()));
            const b = el("div", "inv-badges");
            if (ev.event_type === "planned_operation") b.appendChild(badge("Planned", "inv-badge-kind"));
            if (ev.event_type === "executed_operation") b.appendChild(badge("Executed", "inv-badge-kind"));
            b.appendChild(badge(st, `inv-badge-status-${st}`));
            h.appendChild(b);
            li.appendChild(h);
            if (ev.description) li.appendChild(el("p", "inv-item-desc", ev.description));
            if (Array.isArray(ev.evidence_refs) && ev.evidence_refs.length > 0) {
                const rw = el("div", "inv-refs");
                ev.evidence_refs.forEach(r => rw.appendChild(makeRefButton(r, invId, false)));
                li.appendChild(rw);
            }
            const tParts = [];
            if (ev.observed_at) tParts.push(`Observed: ${ev.observed_at}`);
            if (ev.started_at) tParts.push(`Started: ${ev.started_at}`);
            if (ev.completed_at) tParts.push(`Completed: ${ev.completed_at}`);
            if (typeof ev.duration_ms === "number" && Number.isFinite(ev.duration_ms)) {
                tParts.push(`Duration: ${ev.duration_ms.toFixed(1)} ms`);
            }
            if (tParts.length > 0) li.appendChild(el("div", "inv-timing", tParts.join(" · ")));
            if (ev.details && Object.keys(ev.details).length > 0) {
                const det = el("details", "inv-details");
                det.appendChild(el("summary", "", "Inspect safe details"));
                det.appendChild(el("pre", "inv-pre", JSON.stringify(ev.details, null, 2)));
                li.appendChild(det);
            }
            ol.appendChild(li);
        });
        card.appendChild(ol);
        return card;
    }

    function renderEvidenceExplorer(explorer, invId) {
        const card = el("section", "ev-explorer-card");
        card.setAttribute("aria-label", "Evidence Explorer");
        card.dataset.investigationId = invId;
        card.dataset.invSection = "evidence";

        const head = el("div", "inv-card-header");
        head.appendChild(el("h3", "inv-card-title", "Evidence Explorer"));
        card.appendChild(head);

        if (!explorer || !Array.isArray(explorer.items) || explorer.items.length === 0) {
            card.appendChild(el("p", "inv-empty", "No normalized evidence items were collected for this response."));
            return card;
        }

        const sum = explorer.summary || {};
        const sumBar = el("div", "ev-summary-bar");
        sumBar.appendChild(badge(`Total: ${sum.total ?? explorer.items.length}`, "inv-badge-kind"));
        sumBar.appendChild(badge(`Collected: ${sum.collected ?? 0}`, "inv-badge-status-collected"));
        sumBar.appendChild(badge(`Empty: ${sum.empty ?? 0}`, "inv-badge-status-empty"));
        sumBar.appendChild(badge(`Failed: ${sum.error ?? 0}`, "inv-badge-status-error"));
        sumBar.appendChild(badge(`Skipped: ${sum.skipped ?? 0}`, "inv-badge-status-skipped"));
        if (explorer.truncation && explorer.truncation.truncated) {
            sumBar.appendChild(badge(`Truncated (${explorer.displayed_items}/${explorer.total_items})`, "ev-trunc-badge"));
        }
        card.appendChild(sumBar);

        const controls = el("div", "ev-controls");
        const search = el("input", "ev-search-input");
        search.type = "search";
        search.placeholder = "Filter by resource, operation, ref, or summary...";
        search.setAttribute("aria-label", "Filter evidence items");
        const statusFilter = el("select", "ev-filter-select");
        statusFilter.setAttribute("aria-label", "Filter evidence by status");
        [["all", "All statuses"], ["collected", "Collected"], ["empty", "Empty"], ["error", "Failed"], ["skipped", "Skipped"]].forEach(([v, t]) => {
            const opt = el("option", "", t);
            opt.value = v;
            statusFilter.appendChild(opt);
        });
        controls.appendChild(search);
        controls.appendChild(statusFilter);
        card.appendChild(controls);

        const list = el("div", "ev-list");
        const frag = document.createDocumentFragment();
        const itemNodes = [];

        explorer.items.forEach(item => {
            const st = safeStatus(item.status);
            const node = el("article", "ev-item");
            node.dataset.investigationId = invId;
            node.dataset.evRef = item.evidence_ref || "";
            node.dataset.evStatus = st;
            node.dataset.evText = `${item.evidence_ref || ""} ${item.tool_name || ""} ${item.resource_id || ""} ${item.namespace || ""} ${item.summary || ""}`.toLowerCase();

            const h = el("div", "inv-item-head");
            h.appendChild(el("span", "inv-item-label", item.evidence_ref || item.tool_name || "Evidence"));
            const b = el("div", "inv-badges");
            if (item.relationship_state && item.relationship_state !== "unreferenced") {
                b.appendChild(badge(item.relationship_state, "inv-badge-kind"));
            }
            if (item.summary_truncated || item.error_truncated) {
                b.appendChild(badge("Truncated", "ev-trunc-badge"));
            }
            b.appendChild(badge(st, `inv-badge-status-${st}`));
            h.appendChild(b);
            node.appendChild(h);

            const metaBits = [];
            if (item.tool_name) metaBits.push(`Tool: ${item.tool_name}`);
            if (item.resource_id) metaBits.push(`Resource: ${item.resource_id}`);
            if (item.namespace) metaBits.push(`Namespace: ${item.namespace}`);
            if (item.observed_at) metaBits.push(`Observed: ${item.observed_at}`);
            if (metaBits.length > 0) node.appendChild(el("div", "ev-item-meta", metaBits.join(" · ")));

            const det = el("details", "inv-details");
            det.appendChild(el("summary", "", "Inspect redacted evidence summary"));
            det.appendChild(el("pre", "inv-pre", item.summary || "(empty)"));
            if (item.error_detail) {
                det.appendChild(el("pre", "inv-pre", `Error: ${item.error_detail}`));
            }
            node.appendChild(det);

            itemNodes.push(node);
            frag.appendChild(node);
        });
        list.appendChild(frag);
        card.appendChild(list);

        const applyFilter = () => {
            const q = search.value.trim().toLowerCase();
            const sf = statusFilter.value;
            itemNodes.forEach(n => {
                const matchText = !q || n.dataset.evText.includes(q);
                const matchStatus = sf === "all" || n.dataset.evStatus === sf;
                n.style.display = (matchText && matchStatus) ? "" : "none";
            });
        };
        search.addEventListener("input", applyFilter);
        statusFilter.addEventListener("change", applyFilter);

        if (explorer.diagnostics && Array.isArray(explorer.diagnostics.missing_evidence) && explorer.diagnostics.missing_evidence.length > 0) {
            const diag = el("div", "ev-diagnostics");
            diag.appendChild(el("strong", "", "Collection Diagnostics (missing/unavailable checks are not negative evidence):"));
            const ul = el("ul", "rca-list");
            explorer.diagnostics.missing_evidence.forEach(m => ul.appendChild(el("li", "", m)));
            diag.appendChild(ul);
            card.appendChild(diag);
        }

        return card;
    }

    function renderInvestigationExperience(containerEl, payload, options) {
        if (!containerEl) return null;
        const opts = options || {};
        const data = payload || {};
        const serverInvId =
            (data.investigation_trace && data.investigation_trace.investigation_id) ||
            (data.timeline && data.timeline.investigation_id) ||
            (data.evidence_explorer && data.evidence_explorer.investigation_id) ||
            (data.explainable_rca && data.explainable_rca.investigation_id) ||
            null;
        const invId = serverInvId || `local-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

        containerEl.textContent = "";
        containerEl.classList.remove("hidden");
        containerEl.dataset.activeInvestigationId = invId;

        const hasAny = Boolean(data.timeline || data.evidence_explorer || data.explainable_rca || data.investigation_trace || (Array.isArray(data.related_incidents) && data.related_incidents.length) || data.incident_retrieval_status);
        if (!hasAny) {
            containerEl.appendChild(el("p", "inv-empty", "Detailed investigation metadata is unavailable for this response."));
            return invId;
        }

        const header = el("div", "inv-header-bar");
        const cluster =
            (data.investigation_trace && data.investigation_trace.context && data.investigation_trace.context.cluster_id) ||
            (data.timeline && data.timeline.cluster_id) ||
            opts.clusterId ||
            "";
        header.appendChild(el("span", "", cluster ? `Active Cluster: ${cluster}` : "Investigation Details"));
        if (!serverInvId) {
            header.appendChild(badge("Legacy view (local ID)", "inv-badge-kind"));
        } else {
            header.appendChild(badge("Provisional", "inv-badge-status-partial"));
        }
        containerEl.appendChild(header);

        const rail = renderTraceRail(data.investigation_trace, invId);
        if (rail) containerEl.appendChild(rail);

        if (opts.renderAnswer && data.response) {
            const ansCard = el("section", "inv-timeline-card");
            ansCard.dataset.investigationId = invId;
            ansCard.dataset.invSection = "answer";
            ansCard.appendChild(el("h3", "inv-card-title", "Final Answer"));
            ansCard.appendChild(el("pre", "inv-pre", data.response));
            containerEl.appendChild(ansCard);
        }

        containerEl.appendChild(renderExplainableRca(data.explainable_rca, invId));
        containerEl.appendChild(renderTimeline(data.timeline, invId));
        containerEl.appendChild(renderEvidenceExplorer(data.evidence_explorer, invId));
        const relatedEl = renderRelatedIncidents(data.related_incidents, data.incident_retrieval_status, invId);
        if (relatedEl) containerEl.appendChild(relatedEl);

        if (!containerEl.dataset.invDelegated) {
            containerEl.addEventListener("click", evt => {
                const btn = evt.target.closest("button[data-action]");
                if (!btn) return;
                const action = btn.dataset.action;
                const targetInv = btn.dataset.investigationId;
                if (action === "jump-ref") {
                    navigateToInvestigationRef(targetInv, btn.dataset.refId);
                } else if (action === "jump-section") {
                    navigateToSection(containerEl, targetInv, btn.dataset.sectionKey);
                }
            });
            containerEl.dataset.invDelegated = "1";
        }

        storeCache(invId, { containerEl, clusterId: cluster });
        return invId;
    }


    function safeBadgeSuffix(val) {
        return String(val || "unknown").toLowerCase().replace(/[^a-z0-9_]/g, "_");
    }

    function renderRelatedIncidents(incidents, retrievalStatus, invId) {
        const list = Array.isArray(incidents) ? incidents : [];
        const hasStatus = Boolean(retrievalStatus && retrievalStatus !== "empty");
        if (!list.length && !hasStatus) return null;

        const section = el("section", "im-panel");
        section.dataset.investigationId = invId;
        section.dataset.invSection = "related-incidents";

        const header = el("div", "im-header");
        header.appendChild(el("h3", "im-title", "Related Historical Incidents"));
        if (retrievalStatus) {
            header.appendChild(el("span", "im-retrieval-status", `retrieval: ${retrievalStatus}`));
        }
        section.appendChild(header);

        if (!list.length) {
            section.appendChild(
                el(
                    "p",
                    "im-empty-note",
                    retrievalStatus === "schema_unready"
                        ? "Incident memory schema is not migrated yet."
                        : retrievalStatus === "failed" || retrievalStatus === "unavailable"
                            ? "Historical incident retrieval was unavailable; live RCA was not blocked."
                            : "No matching same-cluster historical incidents found."
                )
            );
            return section;
        }

        const listEl = el("div", "im-list");
        for (const inc of list) {
            if (!inc || typeof inc !== "object") continue;
            const card = el("div", "im-card");
            card.appendChild(el("div", "im-card-title", inc.title || "Historical Incident"));

            const badges = el("div", "im-badges");
            const lifecycle = inc.lifecycle_status || "open";
            const verification = inc.verification_status || "pending";
            const tier = inc.knowledge_tier || "historical_only";
            const kStatus = inc.knowledge_status || "not_eligible";
            const provenance = inc.rca_provenance || "llm_classified";

            badges.appendChild(
                badge(`lifecycle: ${lifecycle}`, `im-badge im-badge-lifecycle-${safeBadgeSuffix(lifecycle)}`)
            );
            badges.appendChild(
                badge(`verification: ${verification}`, `im-badge im-badge-verification-${safeBadgeSuffix(verification)}`)
            );
            badges.appendChild(
                badge(`tier: ${tier}`, `im-badge im-badge-tier-${safeBadgeSuffix(tier)}`)
            );
            badges.appendChild(
                badge(`knowledge: ${kStatus}`, `im-badge im-badge-verification-pending`)
            );
            badges.appendChild(
                badge(`rca: ${provenance}`, `im-badge im-badge-verification-pending`)
            );
            card.appendChild(badges);

            const metaParts = [];
            if (inc.namespace) metaParts.push(`ns=${inc.namespace}`);
            if (inc.resource_kind && inc.resource_name) {
                metaParts.push(`${inc.resource_kind}/${inc.resource_name}`);
            }
            if (inc.occurrence_count) metaParts.push(`occurrences=${inc.occurrence_count}`);
            if (inc.match_reason) metaParts.push(`match=${inc.match_reason}`);
            if (metaParts.length) {
                card.appendChild(el("div", "im-card-meta", metaParts.join(" · ")));
            }
            listEl.appendChild(card);
        }
        section.appendChild(listEl);
        return section;
    }

    global.KubeInvestigationView = {
        renderInvestigationExperience,
        navigateToInvestigationRef,
        clearInvestigationState,
        clearHistoricalIncidentState
    };
})(window);
