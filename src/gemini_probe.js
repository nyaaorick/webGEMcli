function hasVisibleApprovalCard(document, approvalSelectors, isVisible) {
    return scanApprovalCards(document, approvalSelectors, isVisible).visible;
}

// Approve control of a visible approval card: "Always allow" first, so Gemini stores the
// permission and stops asking for that tool; "Allow once" and a plain "Allow" are fallbacks.
function findApprovalAllowControl(document, approvalSelectors, isVisible) {
    return scanApprovalCards(document, approvalSelectors, isVisible).allow;
}

function scanApprovalCards(document, approvalSelectors, isVisible) {
    const controls = 'button,[role="button"]';
    const inlineCards = 'remy-confirmation-card-v2,gem-banner.remy-confirmation-card-v2';
    const cards = `dialog,mat-card,[role="dialog"],[role="alertdialog"],[data-test-id*="confirmation"],[data-test-id*="approval"],[data-test-id*="tool-call-card"],${inlineCards}`;
    const groups = 'mat-card-actions,[role="group"],[data-test-id*="actions"],.card-actions,.confirmation-actions,.approval-actions,.button-group,.button-row';
    const headings = 'h1,h2,h3,h4,h5,h6,[role="heading"],[data-test-id*="title"]';
    const prose = 'message-content,.model-response-text,[data-test-id="message-content"],user-query';
    const hidden = '[hidden],[aria-hidden="true"],[inert]';
    const disabled = '[disabled],[aria-disabled="true"]';
    const broadRegion = 'html,body,main,model-response,[role="main"],[role="log"],[role="toolbar"]';
    const inInlineCard = el => !!el.closest(inlineCards) && !el.closest('user-query');
    const visible = el => el && isVisible(el) && !el.closest(hidden) && (!el.closest(prose) || inInlineCard(el));
    const enabledControl = el => !el.disabled && !el.closest(disabled);
    const label = text => (text || '').normalize('NFKC').replace(/[‘’]/g, "'")
        .trim().replace(/\s+/g, ' ').replace(/[.!?:。！？：]+$/u, '').toLowerCase();
    const waits = /^(?:waiting for your input|(?:正在)?等待(?:(?:你|您)(?:的)?|用户|使用者)?(?:输入|輸入|确认|確認|操作))$/u;
    const allow = /^(?:allow(?: once| this time)?|always allow|(?:始终|始終|总是|總是|仅|僅|只)?(?:允许|允許)(?:一次|这一次|這一次|此次|这次|這次)?)$/u;
    const deny = /^(?:don't allow|do not allow|deny|decline|reject|不(?:允许|允許)|拒[绝絕])$/u;
    const allowOnce = /^(?:allow once|allow this time|(?:仅|僅|只)?(?:允许|允許)(?:一次|这一次|這一次|此次|这次|這次)|(?:仅|僅|只)(?:允许|允許))$/u;
    const allowPlain = /^(?:allow|允许|允許)$/u;
    const allowAlways = /always|始终|始終|总是|總是/u;
    const allowRank = labels => labels.some(text => allowAlways.test(text)) ? 0
        : labels.some(text => allowOnce.test(text)) ? 1
            : labels.some(text => allowPlain.test(text)) ? 2 : 3;

    function hasWaitingTitle(region) {
        if (waits.test(label(region.getAttribute('aria-label')))) return true;
        const titles = [...region.children, ...region.querySelectorAll(headings)];
        return titles.some(node => visible(node) && !node.matches(controls)
            && (node.children.length === 0 || node.matches(headings)) && waits.test(label(node.innerText)));
    }

    const byRegion = new Map();
    for (const control of document.querySelectorAll(controls)) {
        if (!visible(control) || !enabledControl(control)) continue;
        const labels = [control.innerText, control.getAttribute('aria-label')].map(label);
        const decision = labels.some(text => deny.test(text)) ? 2
            : labels.some(text => allow.test(text)) || approvalSelectors.some(q => control.matches(q)) ? 1 : 0;
        if (!decision) continue;
        const rank = decision === 1 ? allowRank(labels) : -1;
        const parent = control.parentElement;
        for (const region of [parent, parent?.closest(groups), parent?.closest(cards)]) {
            if (visible(region) && !region.matches(broadRegion)) {
                const entry = byRegion.get(region) || { decisions: 0, allow: [] };
                entry.decisions |= decision;
                if (rank >= 0) entry.allow.push({ control, rank });
                byRegion.set(region, entry);
            }
        }
    }
    let visibleCard = false;
    let best = null;
    for (const [region, entry] of byRegion) {
        if (entry.decisions !== 3 && !hasWaitingTitle(region)) continue;
        visibleCard = true;
        for (const candidate of entry.allow) {
            if (!best || candidate.rank < best.rank) best = candidate;
        }
    }
    if (!visibleCard) {
        visibleCard = Array.from(document.querySelectorAll(cards)).some(card => {
            if (!visible(card) || card.matches(controls) || !hasWaitingTitle(card)) return false;
            const cardControls = Array.from(card.querySelectorAll(controls)).filter(visible);
            return cardControls.length === 0 || cardControls.some(enabledControl);
        });
    }
    return { visible: visibleCard, allow: best ? best.control : null };
}

function replyFingerprint(text) {
    let hash = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
        hash = Math.imul(hash ^ text.charCodeAt(i), 0x01000193);
    }
    return hash >>> 0;
}

function modeControlLabel(el) {
    const values = [el.innerText, el.getAttribute?.('aria-label'), el.getAttribute?.('title'), el.getAttribute?.('data-mode')];
    for (const value of values.filter(Boolean)) {
        const label = String(value).normalize('NFKC').trim().replace(/\s+/g, ' ').toLowerCase();
        if (/^(?:(?:switch to|select|use) )?(chat|task)(?: mode)?$/.test(label)) return label.match(/chat|task/)[0];
    }
    const testId = el.getAttribute?.('data-test-id') || '';
    if (/mode/i.test(testId)) {
        const tokens = testId.toLowerCase().match(/[a-z0-9]+/g) || [];
        if (tokens.includes('task')) return 'task';
        if (tokens.includes('chat')) return 'chat';
    }
    return null;
}

function isModeControlActive(el) {
    const active = node => {
        if (!node) return false;
        const current = node.getAttribute?.('aria-current');
        if (node.getAttribute?.('aria-pressed') === 'true'
            || node.getAttribute?.('aria-selected') === 'true'
            || (current && current !== 'false')) return true;
        return String(node.className?.baseVal ?? node.className ?? '')
            .split(/\s+/).some(token => /^(selected|active|checked|is-selected|is-active)$/i.test(token));
    };
    return active(el) || active(el.parentElement);
}

function findModeControls(selectors, input) {
    const candidates = new Map();
    for (const selector of selectors || []) {
        try { for (const el of document.querySelectorAll(selector)) candidates.set(el, true); } catch (_) { /* ignore invalid overrides */ }
    }
    const semanticSelectors = ['button', '[role="button"]', '[role="tab"]', '[role="menuitemradio"]', '[role="menuitem"]', '[role="option"]'];
    for (const selector of semanticSelectors) {
        for (const el of document.querySelectorAll(selector)) if (!candidates.has(el)) candidates.set(el, false);
    }
    const inputAncestors = new Set();
    for (let node = input, depth = 0; node && depth < 10; node = node.parentElement, depth++) inputAncestors.add(node);
    const inputMain = input?.closest?.('main,[role="main"]') || null;
    return [...candidates].flatMap(([el, customSelector]) => {
        const tag = el.tagName?.toLowerCase();
        const role = el.getAttribute?.('role');
        const actionable = customSelector || tag === 'button' || ['button', 'tab', 'menuitemradio', 'menuitem', 'option'].includes(role);
        if (!actionable || !isVis(el) || el.closest?.('bard-sidenav,side-navigation-content,nav,[role="navigation"],user-query,message-content,model-response,conversation-list,[data-test-id="all-conversations"]')) return [];
        if (el.disabled || el.hasAttribute?.('disabled') || el.getAttribute?.('aria-disabled') === 'true') return [];
        const style = getComputedStyle(el);
        if (style.pointerEvents === 'none' || style.opacity === '0') return [];
        const mode = modeControlLabel(el);
        if (!mode) return [];
        let sameInputRegion = false;
        for (let node = el, depth = 0; node && depth < 10; node = node.parentElement, depth++) {
            if (inputAncestors.has(node)) { sameInputRegion = true; break; }
        }
        const sameMain = !!inputMain && el.closest?.('main,[role="main"]') === inputMain;
        return [{ el, mode, active: isModeControlActive(el), sameInputRegion, sameMain }];
    }).sort((a, b) => Number(b.sameInputRegion) - Number(a.sameInputRegion)
        || Number(b.sameMain) - Number(a.sameMain));
}
