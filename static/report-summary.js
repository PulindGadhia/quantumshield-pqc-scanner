'use strict';

const scanScope = 'The scanner tested one connection to the address and port shown. Other servers for this website may use different settings. This report covers the connection and certificate. Website content and certificate revocation are outside its scope.';

function explainIncompleteScan(scan) {
  const failures = {
    dns: ['The website address could not be found.', 'Check the spelling and confirm the website opens from a network you trust. Then scan again.'],
    timeout: ['The website did not respond in time.', 'Confirm the website loads over HTTPS. If it does, retry the scan or ask the site owner whether the connection was blocked.'],
    refused: ['The website rejected the connection on this port.', 'Confirm the port with the site owner. Most HTTPS websites use port 443.'],
    tls: ['The scanner could not set up an encrypted connection.', 'Ask the site owner to check the HTTPS configuration and retry.']
  };
  const [reason, retry] = failures[scan.failure_reason] || [
    'The scanner could not finish checking this website.',
    'Check the address and port, then scan again.'
  ];
  const trustFailed = Boolean(scan.verification_error);
  return {
    headline: 'Scan incomplete',
    description: trustFailed ? 'The certificate check failed before the scanner could collect the remaining details.' : reason,
    tone: 'caution',
    checks: [
      ['Connection', 'Incomplete', reason],
      ['Website identity', trustFailed ? 'Could not verify' : 'Not checked',
        'This scan could not confirm who operates the connection.']
    ],
    actions: trustFailed ? ['Ask the site owner to check the certificate and its trust chain.', retry] : [retry],
    precaution: trustFailed
      ? 'If your browser also warns about the certificate, stop before entering passwords or payment details.'
      : 'If you need to sign in or pay, use a known working address for the site and pay attention to browser warnings.',
    scope: scanScope
  };
}

function explainScan(scan) {
  if (scan.scan_error) return explainIncompleteScan(scan);

  const expiry = scan.days_until_expiry;
  const expiryKnown = Number.isFinite(expiry);
  const expired = expiryKnown && expiry < 0;
  const expirySoon = expiryKnown && expiry >= 0 && expiry <= 30;
  const expires = !expiryKnown ? 'Date unavailable' : expired ? 'Expired'
    : expiry === 0 ? 'Expires today' : `${expiry} ${expiry === 1 ? 'day' : 'days'} left`;
  const protocol = scan.tls_version && scan.tls_version !== 'UNKNOWN' ? scan.tls_version.replace('TLSv', 'TLS ') : '';
  const legacyProtocol = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1'].includes(scan.tls_version);
  const findings = (scan.findings || []).join('\n');
  const hasFinding = text => findings.includes(text);
  const keyProtection = scan.key_exchange && scan.key_exchange !== 'UNKNOWN' ? scan.hndl_exposure : undefined;
  const keyStatus = {
    LOW: ['Quantum-resistant method observed', 'The method used to agree on encryption keys includes a recognized quantum-resistant algorithm. The website certificate is checked separately.'],
    HIGH: ['Conventional method observed', 'The connection uses a conventional way to agree on encryption keys. Plan an upgrade for information that needs to stay confidential for years.']
  };
  const quantum = keyStatus[keyProtection] || [
    'Could not determine',
    'This scan could not classify the method used to agree on keys.'
  ];
  const identity = {
    NOT_PQC_READY: 'The scan found at least one conventional method in the connection or certificate.',
    TRANSITIONAL: 'The scan found some quantum-resistant methods. Parts of the connection or certificate may still use conventional methods.',
    PQC_OBSERVED: 'The scan found recognized quantum-resistant methods in the connection and certificate it checked.',
    UNKNOWN: 'The available evidence was insufficient to assess overall quantum readiness.'
  }[scan.quantum_status] || 'The available evidence was insufficient to assess overall quantum readiness.';

  const actions = [];
  if (expired) {
    actions.push('If you manage the website, renew its expired HTTPS certificate and scan again to verify the replacement.');
  } else if (expirySoon && scan.cert_valid) {
    actions.push('If you manage the website, schedule certificate renewal before it expires. Scan again after the new certificate is installed.');
  }
  if (!scan.cert_valid && !expired) {
    actions.push('If you manage the website, check that the certificate covers this exact domain, is within its validity dates, and includes the certificate chain required by browsers.');
  }
  if (hasFinding('Weak or obsolete certificate public key') || hasFinding('obsolete signature hash')) {
    actions.push('Ask the site owner or hosting provider to replace the certificate with one that uses current key sizes and signing methods.');
  }
  if (legacyProtocol || hasFinding('Legacy cipher construction')) {
    actions.push('Ask the hosting provider to disable outdated encryption settings and enable TLS 1.3 where supported. Run another scan after the change.');
  } else if (scan.tls_version === 'TLSv1.2') {
    actions.push('Ask the hosting provider whether TLS 1.3 can be enabled alongside the settings older clients still need.');
  }
  if (keyProtection !== 'LOW' || ['TRANSITIONAL', 'NOT_PQC_READY'].includes(scan.quantum_status)) {
    actions.push('If your data must stay confidential for years, ask your provider what quantum-resistant encryption is available and how you can verify it.');
  }
  if (!actions.length) actions.push('Save this report as a reference and scan again after changes to your certificate, CDN, or hosting provider.');

  const checks = [
    ['Website identity', scan.cert_valid ? 'Certificate verified' : 'Could not verify', scan.cert_valid
      ? 'The certificate matched the website address and passed the trust and date checks.'
      : 'The certificate failed a name, date, or trust check. Open Technical details for the exact error.'],
    ['Encrypted connection', protocol || 'Protocol unavailable',
      protocol ? 'This is the encryption protocol used for the connection we tested.' : 'The scanner did not record an encryption protocol.'],
    ['Certificate expiry', expires, 'Time remaining on the certificate when the scan ran.'],
    ['Quantum readiness', quantum[0], `${quantum[1]} ${identity}`]
  ];
  const needsReview = scan.risk_level === 'HIGH' || legacyProtocol || hasFinding('CRITICAL:');
  return {
    headline: expired ? 'Certificate has expired' : !scan.cert_valid ? 'Certificate needs attention'
      : needsReview ? 'Encryption settings need attention' : expirySoon ? 'Certificate renewal is due soon' : 'Website certificate verified',
    description: !scan.cert_valid ? 'The website responded over an encrypted connection, but the scanner could not verify its identity.'
      : needsReview ? 'The certificate passed verification. The scan found settings that the site owner should review.'
        : 'The website responded over an encrypted connection and passed the certificate check.',
    tone: expired || !scan.cert_valid || needsReview || expirySoon ? 'caution' : 'verified',
    checks,
    actions,
    precaution: !scan.cert_valid || expired
      ? 'Confirm the address through a trusted source. If your browser shows a certificate warning, leave the page before entering passwords or payment details.'
      : 'Check the address before signing in or paying. A valid certificate confirms the connection to the address you entered. It does not tell you whether that website is trustworthy.',
    scope: scanScope
  };
}
