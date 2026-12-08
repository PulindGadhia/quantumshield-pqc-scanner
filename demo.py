#!/usr/bin/env python3
"""CLI client for the running QuantumShield API."""
import argparse
import json
import os
import sys
from pathlib import Path

import requests


def main():
    parser=argparse.ArgumentParser(description='Scan authorized TLS endpoints using QuantumShield')
    parser.add_argument('--api',default='http://127.0.0.1:8000',help='Server URL, with optional /api suffix')
    parser.add_argument('--target',action='append',help='Hostname or IP; repeat for multiple endpoints')
    parser.add_argument('--port',type=int,default=443)
    parser.add_argument('--output',type=Path,help='Save full JSON results')
    parser.add_argument('--fail-on-high',action='store_true',help='Return exit code 2 when high risk is observed')
    args=parser.parse_args()
    base=args.api.rstrip('/').removesuffix('/api')
    headers={'X-API-Key':os.environ['QUANTUMSHIELD_API_KEY']} if os.getenv('QUANTUMSHIELD_API_KEY') else {}
    try:
        requests.get(base+'/health',timeout=5).raise_for_status()
    except requests.RequestException as exc:
        print(f'Cannot reach {base}: {exc}. Start the server with: python main.py',file=sys.stderr)
        return 1
    results=[];failed=False
    for target in args.target or ['example.com']:
        try:
            response=requests.post(base+'/api/scan/',json={'target':target,'port':args.port},headers=headers,timeout=75)
            if not response.ok:
                print(f'{target}: {response.status_code} {response.text}',file=sys.stderr);failed=True;continue
            result=response.json();results.append(result)
            score=result['risk_score'] if result['risk_score'] is not None else 'unscored'
            print(f"{target}:{args.port} | {result['tls_version']} | {result['quantum_status']} | {result['risk_level']} ({score})")
            if result['scan_error']:
                print(f"  Scan failed: {result['scan_error']}");failed=True
            for finding in result['findings']:print('  '+finding)
        except requests.RequestException as exc:
            print(f'{target}: {exc}',file=sys.stderr);failed=True
    if args.output:args.output.write_text(json.dumps(results,indent=2)+'\n')
    if failed:return 1
    if args.fail_on_high and any(r['risk_level']=='HIGH' for r in results):return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
