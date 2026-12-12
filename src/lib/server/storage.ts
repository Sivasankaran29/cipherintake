import fs from 'node:fs';
import path from 'node:path';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';

export type StorageDriver = 'local' | 's3';

export interface StorageHealthResult {
  ok: boolean;
  driver: StorageDriver;
  detail?: string;
}

export interface BlobStorageAdapter {
  putEncryptedBlob(objectKey: string, bytes: Uint8Array): Promise<void>;
  getEncryptedBlob(objectKey: string): Promise<Uint8Array | null>;
  deleteEncryptedBlob(objectKey: string, secureOverwrite?: boolean): Promise<boolean>;
  healthCheck(): Promise<StorageHealthResult>;
}

const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]+$/;
const SAFE_OBJECT_KEY_REGEX = /^blobs\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\.cipherintake\.enc$/;

/**
 * Constructs a strictly opaque, path-traversal-proof object storage key.
 * Refuses any filename, slash, dot, or non-ID characters.
 */
export function buildBlobObjectKey(workspaceId: string, submissionId: string): string {
  if (!SAFE_ID_REGEX.test(workspaceId) || !SAFE_ID_REGEX.test(submissionId)) {
    throw new Error('Invalid workspaceId or submissionId for blob object key.');
  }
  return `blobs/${workspaceId}/${submissionId}.cipherintake.enc`;
}

function assertValidObjectKey(objectKey: string): void {
  if (!SAFE_OBJECT_KEY_REGEX.test(objectKey) || objectKey.includes('..')) {
    throw new Error(`Invalid or unsafe blob objectKey: "${objectKey}"`);
  }
}

class LocalBlobStorageAdapter implements BlobStorageAdapter {
  private readonly baseDir: string;

  constructor(localStorageDir: string) {
    this.baseDir = path.resolve(localStorageDir);
  }

  private resolveContainedPath(objectKey: string): string {
    assertValidObjectKey(objectKey);
    const resolved = path.resolve(this.baseDir, objectKey);
    const prefix = this.baseDir.endsWith(path.sep)
      ? this.baseDir
      : `${this.baseDir}${path.sep}`;
    if (!resolved.startsWith(prefix)) {
      throw new Error('Path traversal attempt blocked in local blob storage.');
    }
    return resolved;
  }

  public async putEncryptedBlob(objectKey: string, bytes: Uint8Array): Promise<void> {
    const targetPath = this.resolveContainedPath(objectKey);
    await fs.promises.mkdir(path.dirname(targetPath), { recursive: true });
    await fs.promises.writeFile(targetPath, bytes);
  }

  public async getEncryptedBlob(objectKey: string): Promise<Uint8Array | null> {
    const targetPath = this.resolveContainedPath(objectKey);
    try {
      const buf = await fs.promises.readFile(targetPath);
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }

  public async deleteEncryptedBlob(
    objectKey: string,
    secureOverwrite = true,
  ): Promise<boolean> {
    const targetPath = this.resolveContainedPath(objectKey);
    try {
      const stat = await fs.promises.stat(targetPath);
      if (secureOverwrite && stat.size > 0) {
        const handle = await fs.promises.open(targetPath, 'r+');
        try {
          const chunkSize = Math.min(stat.size, 1024 * 1024);
          const zeroChunk = Buffer.alloc(chunkSize, 0);
          let offset = 0;
          while (offset < stat.size) {
            const toWrite = Math.min(chunkSize, stat.size - offset);
            await handle.write(zeroChunk, 0, toWrite, offset);
            offset += toWrite;
          }
          await handle.sync();
        } finally {
          await handle.close();
        }
      }
      await fs.promises.unlink(targetPath);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  public async healthCheck(): Promise<StorageHealthResult> {
    try {
      await fs.promises.mkdir(this.baseDir, { recursive: true });
      await fs.promises.access(this.baseDir, fs.constants.R_OK | fs.constants.W_OK);
      return { ok: true, driver: 'local' };
    } catch (err) {
      return {
        ok: false,
        driver: 'local',
        detail: err instanceof Error ? err.message : 'Local storage inaccessible',
      };
    }
  }
}

class S3BlobStorageAdapter implements BlobStorageAdapter {
  private readonly client: S3Client;
  private readonly bucket: string;

  constructor() {
    const bucket = process.env.S3_BUCKET?.trim();
    const accessKeyId = process.env.S3_ACCESS_KEY_ID?.trim();
    const secretAccessKey = process.env.S3_SECRET_ACCESS_KEY?.trim();
    const endpoint = process.env.S3_ENDPOINT?.trim();
    const region = process.env.S3_REGION?.trim() || 'auto';

    if (!bucket || !accessKeyId || !secretAccessKey) {
      throw new Error(
        'S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY are required when STORAGE_DRIVER=s3.',
      );
    }

    this.bucket = bucket;
    this.client = new S3Client({
      region,
      ...(endpoint ? { endpoint, forcePathStyle: true } : {}),
      credentials: {
        accessKeyId,
        secretAccessKey,
      },
    });
  }

  public async putEncryptedBlob(objectKey: string, bytes: Uint8Array): Promise<void> {
    assertValidObjectKey(objectKey);
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: objectKey,
        Body: bytes,
        ContentType: 'application/octet-stream',
      }),
    );
  }

  public async getEncryptedBlob(objectKey: string): Promise<Uint8Array | null> {
    assertValidObjectKey(objectKey);
    try {
      const res = await this.client.send(
        new GetObjectCommand({
          Bucket: this.bucket,
          Key: objectKey,
        }),
      );
      if (!res.Body) {
        return null;
      }
      return await res.Body.transformToByteArray();
    } catch (err) {
      const status = (err as { $metadata?: { httpStatusCode?: number }; name?: string });
      if (
        status?.name === 'NoSuchKey' ||
        status?.name === 'NotFound' ||
        status?.$metadata?.httpStatusCode === 404
      ) {
        return null;
      }
      throw err;
    }
  }

  public async deleteEncryptedBlob(
    objectKey: string,
    _secureOverwrite = true,
  ): Promise<boolean> {
    assertValidObjectKey(objectKey);
    await this.client.send(
      new DeleteObjectCommand({
        Bucket: this.bucket,
        Key: objectKey,
      }),
    );
    return true;
  }

  public async healthCheck(): Promise<StorageHealthResult> {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
      return { ok: true, driver: 's3' };
    } catch (err) {
      return {
        ok: false,
        driver: 's3',
        detail: err instanceof Error ? err.message : 'S3 bucket health check failed',
      };
    }
  }
}

export function resolveStorageDriver(): StorageDriver {
  const raw = (process.env.STORAGE_DRIVER ?? 'local').trim().toLowerCase();
  if (raw === 'local' || raw === 's3') {
    return raw;
  }
  throw new Error(`Unsupported STORAGE_DRIVER "${raw}". Expected "local" or "s3".`);
}

interface GlobalStorageHolder {
  __cipherintakeStorage?: BlobStorageAdapter;
}

const storageHolder = globalThis as unknown as GlobalStorageHolder;

export function getStorageAdapter(): BlobStorageAdapter {
  if (storageHolder.__cipherintakeStorage) {
    return storageHolder.__cipherintakeStorage;
  }
  const driver = resolveStorageDriver();
  const adapter =
    driver === 's3'
      ? new S3BlobStorageAdapter()
      : new LocalBlobStorageAdapter(process.env.LOCAL_STORAGE_DIR ?? './data/blobs');
  storageHolder.__cipherintakeStorage = adapter;
  return adapter;
}

export function resetStorageAdapterForTests(): void {
  storageHolder.__cipherintakeStorage = undefined;
}
