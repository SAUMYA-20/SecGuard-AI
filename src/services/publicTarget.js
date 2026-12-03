const dns = require('dns');
const ipaddr = require('ipaddr.js');
const DNS_TIMEOUT_MS = 5000;

function isPublicAddress(address) {
  try {
    return ipaddr.process(address).range() === 'unicast';
  } catch (error) {
    return false;
  }
}

function isPublicLookupError() {
  const error = new Error('Target host must resolve only to public IP addresses.');
  error.code = 'TARGET_NOT_PUBLIC';
  return error;
}

function publicLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const lookupOptions = { all: true, verbatim: true };
  if (options && options.family) lookupOptions.family = options.family;
  if (options && options.hints) lookupOptions.hints = options.hints;

  let settled = false;
  const timeout = setTimeout(() => {
    if (settled) return;
    settled = true;
    const error = new Error('Target DNS lookup timed out.');
    error.code = 'ETIMEDOUT';
    callback(error);
  }, DNS_TIMEOUT_MS);

  dns.lookup(hostname, lookupOptions, (error, addresses) => {
    if (settled) return;
    settled = true;
    clearTimeout(timeout);
    if (error) return callback(error);
    if (!Array.isArray(addresses) || addresses.length === 0 || addresses.some((item) => !isPublicAddress(item.address))) {
      return callback(isPublicLookupError());
    }

    if (options && options.all) return callback(null, addresses);
    const selected = addresses[0];
    return callback(null, selected.address, selected.family);
  });
}

module.exports = { isPublicAddress, publicLookup };
