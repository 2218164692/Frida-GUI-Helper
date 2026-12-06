<script setup lang="ts">
/**
 * The document minimap: 72 px of line density, bookmarks, and the viewport.
 *
 * It draws from props rather than from the editor DOM, so it never needs a
 * reference to the `EditorView`: `scrollMetrics` keeps `scrollTop`/`scrollHeight`
 * current, and the source and bookmark lists come straight from the store.
 *
 * Colours are resolved from `styles/tokens.css` at paint time and cached per
 * theme, because a canvas cannot read `var(--token)`. Nothing in this file names
 * a colour: a token that is missing simply disables painting for that frame
 * instead of falling back to an invented value.
 *
 * Huge files are sampled, not rendered line by line: the loop always runs once
 * per device row, and `step` decides which source line that row stands for, so a
 * 50 000-line script costs the same as a 500-line one.
 */

import { onBeforeUnmount, onMounted, ref, watch } from "vue";

const props = defineProps<{
  source: string;
  bookmarks: readonly number[];
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
  /** Re-reads the CSS tokens whenever the shell flips theme. */
  dark: boolean;
}>();

const emit = defineEmits<{ scrollToRatio: [ratio: number] }>();

interface MinimapTokens {
  background: string;
  muted: string;
  accent: string;
}

const WIDTH = 72;
const MIN_THUMB_HEIGHT = 10;
const LINE_ALPHA = 0.4;

const canvasRef = ref<HTMLCanvasElement | null>(null);
let frame = 0;
let observer: ResizeObserver | null = null;
let dragging = false;
let cachedSource = "";
let cachedLines: string[] = [];
let tokens: MinimapTokens | null = null;
let tokensTheme: boolean | null = null;

/** Reads the semantic tokens this canvas paints with; `null` until CSS is ready. */
function readTokens(): MinimapTokens | null {
  if (tokens !== null && tokensTheme === props.dark) {
    return tokens;
  }

  if (typeof document === "undefined") {
    return null;
  }

  const style = getComputedStyle(document.documentElement);
  const background = style.getPropertyValue("--code-background").trim();
  const muted = style.getPropertyValue("--text-muted").trim();
  const accent = style.getPropertyValue("--accent").trim();

  if (background === "" || muted === "" || accent === "") {
    // The stylesheet has not applied yet (or a headless host has none): try again
    // next frame rather than caching an empty palette.
    return null;
  }

  tokens = { background, muted, accent };
  tokensTheme = props.dark;
  return tokens;
}

function sourceLines(): string[] {
  if (cachedSource !== props.source) {
    cachedSource = props.source;
    cachedLines = props.source.split("\n");
  }

  return cachedLines;
}

function draw(): void {
  const canvas = canvasRef.value;
  if (canvas === null) {
    return;
  }

  const context = canvas.getContext("2d");
  if (context === null) {
    return;
  }

  const palette = readTokens();
  if (palette === null) {
    return;
  }

  const dpr = typeof window === "undefined" ? 1 : window.devicePixelRatio || 1;
  const width = canvas.clientWidth > 0 ? canvas.clientWidth : WIDTH;
  const height = canvas.clientHeight > 0 ? canvas.clientHeight : 1;
  const pixelWidth = Math.max(1, Math.round(width * dpr));
  const pixelHeight = Math.max(1, Math.round(height * dpr));

  if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
    canvas.width = pixelWidth;
    canvas.height = pixelHeight;
  }

  context.setTransform(dpr, 0, 0, dpr, 0, 0);
  context.clearRect(0, 0, width, height);
  context.fillStyle = palette.background;
  context.fillRect(0, 0, width, height);

  const lines = sourceLines();
  const total = Math.max(1, lines.length);
  const rows = Math.max(1, Math.min(total, Math.floor(height / 2)));
  const step = Math.max(1, Math.ceil(total / rows));
  const rowHeight = height / rows;

  context.globalAlpha = LINE_ALPHA;
  context.fillStyle = palette.muted;
  for (let row = 0; row < rows; row += 1) {
    const line = lines[Math.min(lines.length - 1, row * step)] ?? "";
    const text = line.trim();
    if (text === "") {
      continue;
    }

    const indent = Math.min(4, Math.max(0, line.length - line.trimStart().length) / 2);
    const left = 4 + indent;
    const available = width - left - 4;
    const barWidth = Math.max(3, available * Math.min(1, text.length / 60));
    context.fillRect(left, row * rowHeight, barWidth, Math.max(1, rowHeight - 0.4));
  }

  context.globalAlpha = 1;
  context.fillStyle = palette.accent;
  for (const line of props.bookmarks) {
    if (!Number.isFinite(line) || line < 1 || line > total) {
      continue;
    }

    const top = ((line - 1) / total) * height;
    context.fillRect(width - 3, top, 3, Math.max(1, height / total));
  }

  const scrollHeight = Math.max(1, props.scrollHeight);
  const thumbHeight = Math.min(height, Math.max(MIN_THUMB_HEIGHT, (props.clientHeight / scrollHeight) * height));
  const thumbTop = Math.min(height - thumbHeight, (props.scrollTop / scrollHeight) * height);

  context.globalAlpha = 0.16;
  context.fillStyle = palette.accent;
  context.fillRect(0, thumbTop, width, thumbHeight);

  context.globalAlpha = 0.65;
  context.strokeStyle = palette.accent;
  context.lineWidth = 1;
  context.strokeRect(0.5, thumbTop + 0.5, width - 1, Math.max(1, thumbHeight - 1));
  context.globalAlpha = 1;
}

function scheduleDraw(): void {
  if (frame !== 0 || typeof requestAnimationFrame === "undefined") {
    draw();
    return;
  }

  frame = requestAnimationFrame(() => {
    frame = 0;
    draw();
  });
}

/** Where a pointer event lands in the document, as a 0..1 ratio. */
function ratioFrom(event: PointerEvent): number {
  const canvas = canvasRef.value;
  if (canvas === null) {
    return 0;
  }

  const rect = canvas.getBoundingClientRect();
  if (rect.height <= 0) {
    return 0;
  }

  return Math.min(1, Math.max(0, (event.clientY - rect.top) / rect.height));
}

function onPointerDown(event: PointerEvent): void {
  dragging = true;
  canvasRef.value?.setPointerCapture?.(event.pointerId);
  emit("scrollToRatio", ratioFrom(event));
}

function onPointerMove(event: PointerEvent): void {
  if (dragging) {
    emit("scrollToRatio", ratioFrom(event));
  }
}

function onPointerUp(event: PointerEvent): void {
  dragging = false;
  canvasRef.value?.releasePointerCapture?.(event.pointerId);
}

watch(
  () => [
    props.source,
    props.bookmarks,
    props.scrollTop,
    props.scrollHeight,
    props.clientHeight,
    props.dark
  ],
  () => scheduleDraw(),
  { deep: true }
);

onMounted(() => {
  scheduleDraw();

  if (typeof ResizeObserver !== "undefined" && canvasRef.value !== null) {
    observer = new ResizeObserver(() => scheduleDraw());
    observer.observe(canvasRef.value);
  }
});

onBeforeUnmount(() => {
  observer?.disconnect();
  observer = null;

  if (frame !== 0 && typeof cancelAnimationFrame !== "undefined") {
    cancelAnimationFrame(frame);
    frame = 0;
  }
});
</script>

<template>
  <div class="minimap shrink-0 overflow-hidden border-l border-border bg-code-background">
    <canvas
      ref="canvasRef"
      class="block h-full w-full cursor-pointer"
      aria-hidden="true"
      @pointerdown="onPointerDown"
      @pointermove="onPointerMove"
      @pointerup="onPointerUp"
      @pointercancel="onPointerUp"
    />
  </div>
</template>

<style scoped>
.minimap {
  width: 72px;
  min-height: 0;
  touch-action: none;
}

@media (max-width: 899px) {
  .minimap {
    display: none;
  }
}
</style>
