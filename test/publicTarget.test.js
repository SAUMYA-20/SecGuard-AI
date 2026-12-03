const assert = require('node:assert/strict');
const test = require('node:test');
const { isPublicAddress, publicLookup } = require('../src/services/publicTarget');

test('allows globally routable addresses and rejects private or special ranges', () => {
  assert.equal(isPublicAddress('1.1.1.1'), true);
  assert.equal(isPublicAddress('2606:4700:4700::1111'), true);
  for (const address of [
    '127.0.0.1',
    '10.0.0.8',
    '172.20.0.2',
    '192.168.1.1',
    '169.254.10.20',
    '192.0.2.1',
    '::1',
    'fc00::1',
    'fe80::1',
    '::ffff:127.0.0.1'
  ]) {
    assert.equal(isPublicAddress(address), false, `${address} should not be considered public`);
  }
});

test('connection lookup rejects localhost addresses', async () => {
  const error = await new Promise((resolve) => {
    publicLookup('localhost', {}, (lookupError) => resolve(lookupError));
  });
  assert.equal(error.code, 'TARGET_NOT_PUBLIC');
});
