// Pure domain email-health checking logic. No Apify dependency, so it can be
// unit-tested with an injected fake DNS resolver.
import { Resolver } from 'node:dns/promises';

export function normalizeDomain(raw) {
    if (typeof raw !== 'string') return null;
    let s = raw.trim().toLowerCase();
    if (!s) return null;
    if (s.includes('@')) s = s.split('@').pop(); // email -> domain
    s = s.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    s = s.replace(/^www\./, '').replace(/\.$/, '');
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s)) return null;
    return s;
}

export function parseSpf(txt) {
    if (!txt) return null;
    const parts = txt.trim().split(/\s+/);
    const mechanisms = parts.slice(1);
    const all = mechanisms.find((m) => /^[+\-~?]?all$/.test(m)) || null;
    return {
        record: txt,
        mechanisms,
        includes: mechanisms.filter((m) => m.startsWith('include:')).map((m) => m.slice(8)),
        redirects: mechanisms.filter((m) => m.startsWith('redirect=')).map((m) => m.slice(9)),
        allQualifier: all ? (all === 'all' ? '+' : all[0]) : null,
        dnsLookupCount: mechanisms.filter((m) => /^(include:|a($|:)|mx($|:)|ptr($|:)|exists:|redirect=)/.test(m)).length,
    };
}

export function parseDmarc(txt) {
    if (!txt) return null;
    const tags = {};
    for (const part of txt.split(';')) {
        const [k, ...v] = part.trim().split('=');
        if (k) tags[k.trim()] = v.join('=').trim();
    }
    return {
        record: txt,
        policy: tags.p || null,
        subdomainPolicy: tags.sp || tags.p || null,
        pct: tags.pct ? Number(tags.pct) : 100,
        rua: tags.rua || null,
        ruf: tags.ruf || null,
        adkim: tags.adkim || 'r',
        aspf: tags.aspf || 'r',
    };
}

export function scoreDomain({ mx, spf, dmarc, dkimFound, mtaSts }) {
    let score = 0;
    const issues = [];
    if (mx.length) score += 25; else issues.push('No MX records: domain cannot receive email.');
    if (spf) {
        score += 20;
        if (spf.allQualifier === '-') score += 10;
        else if (spf.allQualifier === '~') { score += 6; issues.push('SPF ends with ~all (softfail); -all is stronger.'); }
        else issues.push('SPF has no -all/~all terminator.');
        if (spf.dnsLookupCount > 10) issues.push(`SPF uses ${spf.dnsLookupCount} DNS lookups (limit is 10, record may permerror).`);
    } else issues.push('No SPF record: anyone can spoof this domain.');
    if (dmarc) {
        score += 15;
        if (dmarc.policy === 'reject') score += 15;
        else if (dmarc.policy === 'quarantine') { score += 10; issues.push('DMARC policy is quarantine; reject is strongest.'); }
        else issues.push('DMARC policy is none (monitoring only, no protection).');
        if (!dmarc.rua) issues.push('DMARC has no rua reporting address.');
        if (dmarc.pct < 100) issues.push(`DMARC pct=${dmarc.pct}: policy applies to only part of mail.`);
    } else issues.push('No DMARC record: receivers have no spoofing policy to enforce.');
    if (dkimFound.length) score += 10; else issues.push('No DKIM key found for the checked selectors (custom selectors may exist).');
    if (mtaSts) score += 5;
    return { score: Math.min(100, score), issues };
}

async function txtJoined(resolver, name) {
    try {
        const records = await resolver.resolveTxt(name);
        return records.map((chunks) => chunks.join(''));
    } catch { return []; }
}

export async function checkDomain(domain, { resolver, dkimSelectors = ['google', 'default', 'selector1', 'selector2', 'k1', 's1', 'mail'] } = {}) {
    const r = resolver || new Resolver();
    const [mxRaw, rootTxt, dmarcTxt, mtaStsTxt, tlsRptTxt] = await Promise.all([
        r.resolveMx(domain).catch(() => []),
        txtJoined(r, domain),
        txtJoined(r, `_dmarc.${domain}`),
        txtJoined(r, `_mta-sts.${domain}`),
        txtJoined(r, `_smtp._tls.${domain}`),
    ]);
    const mx = mxRaw.sort((a, b) => a.priority - b.priority)
        .map((m) => ({ exchange: m.exchange, priority: m.priority }));
    const spf = parseSpf(rootTxt.find((t) => t.toLowerCase().startsWith('v=spf1')) || null);
    const dmarc = parseDmarc(dmarcTxt.find((t) => t.toLowerCase().startsWith('v=dmarc1')) || null);
    const dkimChecks = await Promise.all(dkimSelectors.map(async (sel) => {
        const txt = await txtJoined(r, `${sel}._domainkey.${domain}`);
        const rec = txt.find((t) => /v=DKIM1|k=rsa|p=/.test(t));
        return rec ? { selector: sel, record: rec } : null;
    }));
    const dkimFound = dkimChecks.filter(Boolean);
    const mtaSts = mtaStsTxt.find((t) => t.toLowerCase().startsWith('v=stsv1')) || null;
    const { score, issues } = scoreDomain({ mx, spf, dmarc, dkimFound, mtaSts });
    return {
        domain,
        checkedAt: new Date().toISOString(),
        score,
        grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F',
        canReceiveEmail: mx.length > 0,
        mx,
        spf,
        dmarc,
        dkim: { selectorsChecked: dkimSelectors, found: dkimFound },
        mtaSts: mtaSts ? { record: mtaSts } : null,
        tlsRpt: tlsRptTxt[0] ? { record: tlsRptTxt[0] } : null,
        issues,
    };
}

export async function checkDomains(domains, { concurrency = 10, onResult, ...opts } = {}) {
    const results = new Array(domains.length);
    let idx = 0;
    async function worker() {
        while (idx < domains.length) {
            const i = idx++;
            results[i] = await checkDomain(domains[i], opts);
            if (onResult) await onResult(results[i]);
        }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, domains.length || 1) }, worker));
    return results;
}
