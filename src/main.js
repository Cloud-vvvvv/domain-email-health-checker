import { Actor, log } from 'apify';
import { Resolver } from 'node:dns/promises';
import { normalizeDomain, checkDomains } from './checker.js';

await Actor.init();

const input = (await Actor.getInput()) || {};
const rawDomains = input.domains || [];
const domains = [...new Set(rawDomains.map(normalizeDomain).filter(Boolean))];
const invalid = rawDomains.filter((d) => !normalizeDomain(d));
if (invalid.length) log.warning(`Skipped ${invalid.length} invalid entries: ${invalid.slice(0, 5).join(', ')}`);
if (!domains.length) throw new Error('No valid domains in input. Provide e.g. ["example.com", "user@company.com"].');

// Use the platform's system DNS resolver (external resolvers may be blocked).
const resolver = new Resolver();
const timeoutMs = input.timeoutMs ?? 5000;
const withTimeout = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('DNS timeout')), timeoutMs))]);
const timedResolver = {
    resolveMx: (d) => withTimeout(resolver.resolveMx(d)),
    resolveTxt: (d) => withTimeout(resolver.resolveTxt(d)),
};

log.info(`Checking ${domains.length} domain(s)...`);
await checkDomains(domains, {
    resolver: timedResolver,
    concurrency: Math.min(input.concurrency ?? 10, 50),
    dkimSelectors: input.dkimSelectors?.length ? input.dkimSelectors : undefined,
    onResult: async (result) => {
        await Actor.pushData(result);
        // Pay-per-event: one charge per domain checked. The event name must
        // match the Monetization settings in Apify Console (see README).
        try { await Actor.charge({ eventName: 'domain-checked' }); }
        catch (e) { log.warning(`Charge failed (event not configured?): ${e.message}`); }
        log.info(`${result.domain}: score ${result.score} (${result.grade}), ${result.issues.length} issue(s)`);
    },
});

await Actor.exit();
