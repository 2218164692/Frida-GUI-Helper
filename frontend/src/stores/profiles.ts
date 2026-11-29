/**
 * Run profile store: the saved configurations and the one that ran last.
 *
 * A profile is the unit of one-click re-execution (docs/GLOSSARY.md), so the
 * store keeps the list ordered by use — the last run first, then the most
 * recently touched — and never invents a profile. Selecting one is the run
 * store's job; this module owns the records and the storage commands.
 */

import { computed, ref } from "vue";

import {
  profileDelete,
  profileLast,
  profileList,
  profileMarkRun,
  profileSave
} from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, Profile, ProfileSaveRequest } from "../ipc/types";

const profiles = ref<Profile[]>([]);
const lastRunId = ref<string | null>(null);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

/** Parses one timestamp, treating a missing or invalid one as "never". */
function time(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

const ordered = computed<Profile[]>(() =>
  [...profiles.value].sort((left, right) => {
    const ran = time(right.lastRunAt) - time(left.lastRunAt);
    if (ran !== 0) {
      return ran;
    }

    const touched = time(right.updatedAt) - time(left.updatedAt);
    if (touched !== 0) {
      return touched;
    }

    return left.name.localeCompare(right.name);
  })
);

const lastRun = computed<Profile | null>(() => {
  const byId = profiles.value.find((profile) => profile.id === lastRunId.value);
  if (byId !== undefined) {
    return byId;
  }

  return ordered.value.find((profile) => time(profile.lastRunAt) > 0) ?? null;
});

async function track<T>(task: () => Promise<T>): Promise<T | null> {
  pending.value += 1;
  try {
    const value = await task();
    lastError.value = null;
    return value;
  } catch (error) {
    lastError.value = normalizeError(error);
    return null;
  } finally {
    pending.value -= 1;
  }
}

function upsert(profile: Profile): void {
  const index = profiles.value.findIndex((entry) => entry.id === profile.id);
  if (index === -1) {
    profiles.value = [...profiles.value, profile];
    return;
  }

  const next = [...profiles.value];
  next[index] = profile;
  profiles.value = next;
}

/** Reloads every profile and keeps the "last run" pointer sensible. */
export async function refreshProfiles(): Promise<Profile[]> {
  const list = await track(profileList);
  if (list === null) {
    return profiles.value;
  }

  profiles.value = list;

  const known = list.some((profile) => profile.id === lastRunId.value);
  if (!known) {
    const newest = list
      .filter((profile) => time(profile.lastRunAt) > 0)
      .sort((left, right) => time(right.lastRunAt) - time(left.lastRunAt))[0];
    lastRunId.value = newest?.id ?? null;
  }

  return list;
}

/** Asks the backend which profile ran last, and adopts it into the list. */
export async function loadLastProfile(): Promise<Profile | null> {
  const profile = await track(profileLast);
  if (profile === null) {
    return null;
  }

  lastRunId.value = profile.id;
  upsert(profile);

  return profile;
}

/**
 * Hydrates the list and the last-run pointer in one call.
 *
 * `initWorkbench()` awaits this once per launch, which is what makes
 * `profileLastRun` ready before the first click. It never rejects: a storage
 * failure is kept in `profileError` so the shell still paints and the sidebar
 * can name the reason, and the previous list is left as-is.
 */
export async function hydrateProfiles(): Promise<Profile[]> {
  const list = await refreshProfiles();

  // A failed list read means the store is unreadable; asking for the last-run
  // record next would only clear the error that explains the empty list.
  if (lastError.value !== null) {
    return list;
  }

  await loadLastProfile();

  return list;
}

/** Creates or replaces one profile. */
export async function saveProfile(request: ProfileSaveRequest): Promise<Profile | null> {
  const saved = await track(() => profileSave(request));
  if (saved !== null) {
    upsert(saved);
  }

  return saved;
}

/** Removes one profile; an already-gone id is not a failure. */
export async function deleteProfile(id: string): Promise<boolean> {
  await track(() => profileDelete({ id }));
  if (lastError.value !== null) {
    return false;
  }

  profiles.value = profiles.value.filter((profile) => profile.id !== id);
  if (lastRunId.value === id) {
    lastRunId.value = null;
  }

  return true;
}

/** Records a run and adopts the returned record, which carries a new timestamp. */
export async function markProfileRun(id: string): Promise<Profile | null> {
  const marked = await track(() => profileMarkRun({ id }));
  if (marked !== null) {
    lastRunId.value = marked.id;
    upsert(marked);
  }

  return marked;
}

export const profileListState = ordered;
export const profileLastRun = lastRun;
export const profileBusy = computed(() => pending.value > 0);
export const profileError = computed(() => lastError.value);
