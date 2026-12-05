/**
 * Updater store: the release check, the verified install, and the one place an
 * external link is opened.
 *
 * Three rules shape it:
 *
 * - **The check is the request.** `update_install` is sent the five fields the
 *   user just saw, never "the newest release", so a release published between the
 *   click and the call cannot swap the installer under them.
 * - **Progress is not re-subscribed.** An install reports through the same
 *   `runtime:progress` stream every download uses, folded by
 *   `domain/runtime-progress.ts` and owned by `stores/toolchain.ts`. This store
 *   only filters that book for the `app-update` job, so there is one listener per
 *   event per window (docs/ARCHITECTURE.md §6.4) and two panels cannot disagree
 *   about how far a download got.
 * - **A link is opened, not navigated.** The webview must never leave the
 *   workbench, so the About panel calls `openProjectUrl`, which asks the backend's
 *   two-origin allowlist (`app_open_url`) rather than rendering an `<a href>` that
 *   Tauri would either block or follow.
 */

import { computed, ref } from "vue";

import { appOpenUrl, updateCheck, updateInstall } from "../ipc/client";
import { jobsFor, type RuntimeJob } from "../domain/runtime-progress";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  UpdateCheckResult,
  UpdateInstallOutcome,
  UpdateInstallRequest
} from "../ipc/types";
import { toolchainJobs } from "./toolchain";

/**
 * Job id prefix of an installer download.
 *
 * Mirrors `core::updater::UPDATE_JOB_ID` (`app-update`); the backend mints
 * `<prefix>-<nanos>-<sequence>`, which is what `jobsFor` matches on.
 */
export const UPDATE_JOB_PREFIX = "app-update";

/** How many installer progress rows the About panel shows at once. */
const UPDATE_JOB_LIMIT = 2;

const checking = ref(false);
const installing = ref(false);
const checkResult = ref<UpdateCheckResult | null>(null);
const installOutcome = ref<UpdateInstallOutcome | null>(null);
const lastError = ref<AppError | null>(null);

/** The one installer job this window is watching, newest first. */
const jobs = computed<RuntimeJob[]>(() =>
  jobsFor(toolchainJobs.value, [UPDATE_JOB_PREFIX], UPDATE_JOB_LIMIT)
);

/**
 * Asks the release feed what the newest version is.
 *
 * A failed check is stored, not thrown: the About panel keeps rendering the
 * version it already knows and shows the reason the feed could not be read.
 */
export async function checkForUpdates(): Promise<UpdateCheckResult | null> {
  if (checking.value) {
    return checkResult.value;
  }

  checking.value = true;
  try {
    const result = await updateCheck();
    checkResult.value = result;
    lastError.value = null;
    // A fresh check invalidates a previous install's outcome: it described an
    // installer for a version that may no longer be the newest one.
    installOutcome.value = null;

    return result;
  } catch (error) {
    lastError.value = normalizeError(error);

    return null;
  } finally {
    checking.value = false;
  }
}

/** The request for the release on screen, or `null` before a check answered. */
export function installRequest(): UpdateInstallRequest | null {
  const result = checkResult.value;
  if (result === null) {
    return null;
  }

  return {
    version: result.latestVersion,
    installerName: result.installerName,
    installerUrl: result.installerUrl,
    sha256SumsUrl: result.sha256SumsUrl,
    releaseUrl: result.releaseUrl
  };
}

/**
 * Downloads, verifies, and launches the installer the check reported.
 *
 * The request is rebuilt from the stored check rather than accepted from the
 * caller, so no component can install something the user was not shown.
 */
export async function installUpdate(): Promise<UpdateInstallOutcome | null> {
  if (installing.value) {
    return installOutcome.value;
  }

  const request = installRequest();
  if (request === null) {
    lastError.value = normalizeError(
      new Error("Check for updates before installing one")
    );

    return null;
  }

  installing.value = true;
  try {
    const outcome = await updateInstall(request);
    installOutcome.value = outcome;
    lastError.value = null;

    return outcome;
  } catch (error) {
    lastError.value = normalizeError(error);

    return null;
  } finally {
    installing.value = false;
  }
}

/**
 * Opens one address through the backend's allowlist.
 *
 * Returns whether the call was accepted; a refusal (`params_invalid` for an
 * origin outside the two the product allows) lands in `updaterError` so the panel
 * can say what happened instead of a dead button.
 */
export async function openProjectUrl(url: string): Promise<boolean> {
  try {
    await appOpenUrl({ url });
    lastError.value = null;

    return true;
  } catch (error) {
    lastError.value = normalizeError(error);

    return false;
  }
}

/** Clears every updater fact; used by teardown and by the store's tests. */
export function resetUpdaterState(): void {
  checking.value = false;
  installing.value = false;
  checkResult.value = null;
  installOutcome.value = null;
  lastError.value = null;
}

export const updaterChecking = computed(() => checking.value);
export const updaterInstalling = computed(() => installing.value);
export const updaterCheckResult = computed(() => checkResult.value);
export const updaterInstallOutcome = computed(() => installOutcome.value);
export const updaterError = computed(() => lastError.value);
export const updaterJobs = jobs;
