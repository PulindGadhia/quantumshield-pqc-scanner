'use strict';

function explainScan(scan) {
  const scope = 'This check covers one connection to the address and port shown. Other servers behind the same name may behave differently. It does not check website content, all supported settings, or certificate revocation.';
  if (scan.scan_error) {
    const reasons = {
      dns: ['The website address could not be resolved.', 'Check the spelling and DNS settings, then try again.'],
      timeout: ['The connection took too long.', 'Check that the website responds on the selected port, then try again.'],
      refused: ['The server refused the connection on this port.', 'Check that HTTPS is enabled on the selected port, then try again.'],
      tls: ['The scanner could not finish setting up an encrypted connection.', 'Ask the website administrator to check TLS configuration and retry.']
    };
    const [description, action] = reasons[scan.failure_reason] ||
      ['The scanner could not complete the connection check.', 'Confirm the address and port, then try again.'];
    const trustFailed = Boolean(scan.verification_error);
    return {
      headline: 'Scan incomplete',
      description: trustFailed ? 'Certificate verification failed, and the scanner could not collect the remaining details.' : description,
      tone: 'caution',
      checks: [['Connection', 'Incomplete', description],
        ['Website identity', trustFailed ? 'Verification failed' : 'Not checked',
          trustFailed ? 'This scanner could not verify the certificate presented by the server.' : 'The scanner could not finish the connection check.']],
      actions: trustFailed ? ['Ask the website administrator to check the HTTPS certificate and its trust chain.', action] : [action],
      scope
    };
  }

  const olderProtocol = scan.tls_version === 'TLSv1.2';
  const legacyProtocol = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1'].includes(scan.tls_version);
  const protocol = scan.tls_version && scan.tls_version !== 'UNKNOWN' ? scan.tls_version.replace('TLSv', 'TLS ') : '';
  const expiry = scan.days_until_expiry;
  const expirySoon = Number.isFinite(expiry) && expiry >= 0 && expiry <= 30;
  const keyUnknown = !scan.key_exchange || scan.key_exchange === 'UNKNOWN';
  const classical = scan.quantum_status === 'NOT_PQC_READY';
  const pqcLabel = {
    NOT_PQC_READY: 'Conventional methods observed',
    TRANSITIONAL: 'Some quantum-resistant methods observed',
    PQC_OBSERVED: 'Quantum-resistant methods observed',
    UNKNOWN: 'Not established'
  }[scan.quantum_status] || 'Not established';
  const checks = [
    ['Encrypted connection', protocol || 'Protocol unavailable', protocol
      ? 'The scanner established an encrypted connection using this protocol.'
      : 'The scanner did not record a protocol version.'],
    ['Website identity', scan.cert_valid ? 'Certificate verified' : 'Verification failed',
      scan.cert_valid ? 'The certificate passed this scanner’s checks for trust, website name, and validity dates.'
        : 'The certificate did not pass this scanner’s identity checks. Review the exact error in Technical details.'],
    ['Certificate expiry', !Number.isFinite(expiry) ? 'Date unavailable' : expiry < 0 ? 'Expired' : expiry === 0 ? 'Expires today' : `${expiry} ${expiry === 1 ? 'day' : 'days'} left`,
      'Time remaining when this assessment was run.'],
    ['Quantum readiness', pqcLabel, keyUnknown
      ? 'The scanner could not verify how this connection agreed on its encryption keys. Its protection against future quantum computers remains uncertain.'
      : 'This result describes the methods identified in this connection.']
  ];
  const actions = [];
  if (!scan.cert_valid) actions.push('Ask the website administrator to fix the certificate trust, name, or date issue. Run the scan again after the fix.');
  else if (expirySoon) actions.push('Schedule certificate renewal and confirm that the new certificate is served.');
  if (legacyProtocol || olderProtocol) actions.push('Ask the administrator to review the TLS settings and prefer TLS 1.3 where supported.');
  if (classical || keyUnknown) actions.push('For quantum migration planning, ask the hosting provider which quantum-resistant methods are enabled and how to verify them.');
  if (!actions.length) actions.push('Keep this report as a baseline and rescan after changing your HTTPS settings.');
  const highPriority = !scan.cert_valid || scan.risk_level === 'HIGH';
  return {
    headline: !scan.cert_valid ? 'Certificate needs attention' : highPriority ? 'This connection needs review' : 'Encrypted connection verified',
    description: !scan.cert_valid ? 'The server negotiated encryption, but this scanner could not verify its certificate.'
      : 'The scanner connected over TLS and verified the certificate presented for this endpoint.',
    tone: highPriority ? 'caution' : 'verified',
    checks, actions, scope
  };
}
