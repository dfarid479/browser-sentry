/**
 * Pattern library unit tests — run with: node tests/unit/test-patterns.js
 * No test framework needed. Pure Node.js assert.
 */

'use strict';

const assert = require('assert');
const fs     = require('fs');
const path   = require('path');

const patterns = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../data/patterns.json'), 'utf8')
);

// Helper: repeat character n times (keeps literal strings out of source)
const _r = (c, n) => c.repeat(n);

const CASES = {
  aws_access_key:       { pos: ['AKIAIOSFODNN7EXAMPLE', 'ASIAQWERTYUIOPASDFGH'], neg: ['notanaccesskey', 'BKIAIOSFODNN7EXAMPL'] },
  gcp_api_key:          { pos: ['AIza' + _r('A',35)], neg: ['notakey', 'AIzaBad'] },
  github_pat_classic:   { pos: ['ghp_' + _r('A',36)], neg: ['gha_badtoken', 'nottoken'] },
  github_pat_fine:      { pos: ['github_pat_' + _r('A',82)], neg: ['github_bad_pat_abc'] },
  github_oauth:         { pos: ['gho_' + _r('A',36)], neg: ['ghz_badtoken'] },
  gitlab_pat:           { pos: ['glpat-abcdefghij1234567890'], neg: ['notglpat-', 'glbad-abc'] },
  stripe_secret_key:    { pos: ['sk_' + 'live_' + _r('0',24), 'sk_' + 'test_' + _r('0',24)], neg: ['pk_live_abc', 'sk_bad_abc'] },
  stripe_publishable_key: { pos: ['pk_' + 'live_' + _r('0',24)], neg: ['sk_live_abc'] },
  sendgrid_api_key:     { pos: ['SG.' + _r('A',22) + '.' + _r('A',43)], neg: ['SG.short', 'notSG.'] },
  slack_bot_token:      { pos: ['xoxb-' + _r('0',11) + '-' + _r('0',11) + '-' + _r('A',24)], neg: ['xoxa-bad', 'notaslacktoken'] },
  slack_webhook:        { pos: ['https://hooks.slack.com/services/T' + _r('0',8) + '/B' + _r('0',8) + '/' + _r('A',24)], neg: ['https://example.com/webhook'] },
  discord_bot_token:    { pos: ['M' + _r('A',23) + '.' + _r('A',6) + '.' + _r('A',27)], neg: ['notadiscordtoken'] },
  npm_token:            { pos: ['npm_' + _r('A',36)], neg: ['yarn_token_bad', 'npm_short'] },
  rsa_private_key:      { pos: ['-----BEGIN RSA PRIVATE KEY-----'], neg: ['-----BEGIN PUBLIC KEY-----'] },
  openssh_private_key:  { pos: ['-----BEGIN OPENSSH PRIVATE KEY-----'], neg: ['-----BEGIN OPENSSH PUBLIC KEY-----'] },
  jwt: {
    pos: ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' +
          '.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ' +
          '.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'],
    neg: ['notajwt', 'eyJhbGci.short']
  },
  vault_token:          { pos: ['hvs.' + _r('A',90)], neg: ['hvs.short', 'notavaulttoken'] },
  shopify_secret_key:   { pos: ['shpss_' + _r('A',32)], neg: ['shpbad_abc', 'notshopify'] },
  google_oauth_token:   { pos: ['ya29.' + _r('A',50)], neg: ['ya28.bad', 'notgoogle'] },
  openai_api_key:       { pos: ['sk-' + _r('A',20) + 'T3BlbkFJ' + _r('A',20)], neg: ['sk-proj-notright', 'notanopenaikey'] },
  db_connection_string: { pos: ['postgres://user:hunter2@db.example.com:5432/mydb', 'mongodb://admin:secret@mongo.host.com:27017/app'], neg: ['https://example.com', 'notaconnstring'] },
};

let passed = 0;
let failed = 0;

for (const [patternId, { pos, neg }] of Object.entries(CASES)) {
  const pattern = patterns.find(p => p.id === patternId);
  if (!pattern) {
    console.error(`MISSING pattern: ${patternId}`);
    failed++;
    continue;
  }

  const regex = new RegExp(pattern.regex, pattern.flags || '');

  for (const posCase of pos) {
    if (!regex.test(posCase)) {
      console.error(`FAIL [${patternId}] should match: "${posCase}"`);
      failed++;
    } else {
      passed++;
    }
  }

  for (const negCase of neg) {
    if (regex.test(negCase)) {
      console.error(`FAIL [${patternId}] should NOT match: "${negCase}"`);
      failed++;
    } else {
      passed++;
    }
  }
}

console.log(`\nPattern tests: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
