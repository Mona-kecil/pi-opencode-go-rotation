// Metadata repository: the cross-process, atomic metadata transaction boundary.
//
// Owned by the integration owner after Slice 1 merges. `update()` takes the
// cross-process file lock, reads the latest complete metadata, runs a
// synchronous mutation, validates, increments the revision, atomically persists,
// and releases the lock. No secret-backend, network, or UI operation ever runs
// while the metadata lock is held.
//
// Readers observe either the old complete file or the new complete file, never
// a partial document (atomic temp-file + rename persistence in metadata.ts).

import { getMetadataPath, readMetadataFile, updateMetadataFile } from "./metadata.ts";
import { type MetadataRepository, type PoolMetadata } from "../contracts.ts";

export class FileMetadataRepository implements MetadataRepository {
	readonly path: string;

	constructor(path = getMetadataPath()) {
		this.path = path;
	}

	async read(): Promise<Readonly<PoolMetadata>> {
		// Reads are intentionally lock-free: atomic rename guarantees a complete
		// document. This keeps prompt-time reads hot and never contends with writers.
		return readMetadataFile(this.path);
	}

	async update<T>(
		mutation: (draft: PoolMetadata) => T,
	): Promise<{ readonly metadata: Readonly<PoolMetadata>; readonly result: T }> {
		return updateMetadataFile(mutation, this.path);
	}
}
