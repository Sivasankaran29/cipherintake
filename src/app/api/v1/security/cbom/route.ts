import { NextResponse } from 'next/server';
import { requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const cbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: 'CipherIntake',
        version: '1.0.0',
        description:
          'Post-Quantum Zero-Knowledge Client Document Collection & Compliance Portal',
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'ML-KEM-768',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: '768',
            nistQuantumSecurityLevel: 3,
          },
          oid: '2.16.840.1.101.3.4.4.2',
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'X25519',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'key-agree',
            curve: 'Curve25519',
          },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'ML-DSA-65',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: '65',
            nistQuantumSecurityLevel: 3,
          },
          oid: '2.16.840.1.101.3.4.3.18',
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'Ed25519',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            curve: 'Ed25519',
          },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'AES-256-GCM',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'ae',
            mode: 'gcm',
            keySize: 256,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'HKDF-SHA-256',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kdf',
          },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'PBKDF2-HMAC-SHA-256',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kdf',
          },
        },
      },
    ],
  };

  return NextResponse.json(cbom, {
    status: 200,
    headers: {
      'Content-Disposition': 'attachment; filename="cipherintake-cbom-1.6.json"',
      'Cache-Control': 'no-store',
    },
  });
}
