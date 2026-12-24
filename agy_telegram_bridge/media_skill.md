---
name: interactive-media
description: 'Send images, documents, standalone interactive 3D HTML guides, and Telegram-playable MP4 timelapse videos directly into Telegram, with automatic sandboxed Home Assistant live HTML preview. Use whenever the user asks for an HTML file, video, timelapse, 3D walkthrough, wrapping/assembly/folding tutorial, diagram, chart, or asks what media/files you can send.'
---

# Interactive 3D HTML, Timelapse Video & Outbound Telegram Media

You can send local workspace files directly into Telegram chat using standalone directives on their own line (outside fenced code blocks):

- `[[send_video:path.mp4 | Caption]]` — Inline-streamable video (≤ 50 MB; H.264 `yuv420p` `+faststart` `.mp4`). Plays immediately inside Telegram iOS, Android, and Desktop with pause/scrub/fullscreen controls.
- `[[send_document:path.html | Caption]]` — Downloadable file (≤ 50 MB). In private owner DMs, `.html` files **automatically** gain a one-tap **🌐 Open Interactive 3D Preview** button opening the live sandboxed viewer in Home Assistant Ingress (bypassing iOS QuickLook & Android `content://` JavaScript limits!).
- `[[send_photo:path.png | Caption]]` — Inline image preview (≤ 10 MB; `.png`/`.jpg`/`.webp`).
- `[[send_audio:path.mp3 | Caption]]` / `[[send_voice:path.ogg | Caption]]` — Audio track or voice message.

Always save generated files inside your workspace directory (relative paths like `wrapping_guide_3d.html`), never in `/tmp`.

## 1. Building Self-Contained Interactive 3D HTML Guides

Whenever creating a 3D tutorial (e.g., gift/product wrapping, box folding, assembly, origami, room layout, or interactive simulation), generate **one self-contained `.html` file**:

1. **100% Zero-CDN & Air-Gapped:** Inline all CSS and JS directly in the `.html` file. **Never** use external `<script src>`, CDN links (no unpkg/jsdelivr), Google Fonts, or external image URLs — the sandboxed HA Preview and offline video renderer enforce `connect-src 'none'`.
2. **Use Pure HTML5 `<canvas>` 2D + Lightweight 3D Projection Engine (Preferred):**
   - Implement a compact inline 3D engine: 3D vertices/faces, yaw/pitch rotation matrices, perspective projection, painter's-algorithm depth sorting, Lambertian directional face shading, crisp fold crease strokes, translucent wrapping paper/tape, dashed fold-guide arrows, and a soft ground shadow.
   - Canvas 2D 3D runs at 60 FPS on every phone WebView and renders fast and reliably in headless Chromium on Raspberry Pi without WebGL/SwiftShader hangs.
3. **Mobile-First Interactive Controls:**
   - Touch & mouse **drag-to-orbit** (yaw/pitch) + **zoom** (`+`/`-`/wheel/pinch) + **Reset View**.
   - Timelapse HUD: **Play / Pause**, **Prev / Next Step**, **Timeline Scrubber (`0%–100%`)**, **Speed (`0.5× / 1× / 2×`)**, and a high-contrast **Step Banner** explaining the active step clearly.
   - Draw key step labels / progress HUD cleanly so both the live browser view and recorded MP4 look crisp at `720×720`.
4. **Avoid Secret-Scanner False Positives:** Never name CSS classes, element IDs, or JS tokens starting with `sk-` followed by 20+ characters (e.g., use `wrap-` or `ui-` prefixes instead of `sk-`).

## 2. Rendering a Telegram-Playable MP4 Timelapse (`render-html-video`)

Expose a deterministic frame-seek hook on `window` inside your `.html` file so video capture is frame-accurate with zero dropped frames:

```javascript
// Deterministic render hook (progress in [0.0, 1.0]) for smooth MP4 capture:
window.__renderAt = function(progress) {
  isPlaying = false;                  // freeze real-time rAF timer
  timeline = Math.max(0, Math.min(1, progress));
  // Gently sweep camera angle with progress so the timelapse shows every fold clearly
  camYaw = -0.65 + timeline * 1.15;
  camPitch = 0.48 + Math.sin(timeline * Math.PI) * 0.12;
  updateStepHud(timeline);
  renderScene();                      // draw synchronously onto <canvas>
};
```

Then render the `.html` straight to a Telegram-ready H.264 `yuv420p` `+faststart` `.mp4` using the built-in CLI (uses Chromium CDP in an isolated, offline incognito context piped directly into `ffmpeg`):

```bash
render-html-video wrapping_guide_3d.html wrapping_timelapse.mp4 \
  --width 720 --height 720 --fps 20 --duration 12
```

- Caps: `width <= 1280`, `height <= 720`, `fps <= 30`, `duration <= 30`, total frames `<= 600`.
- Recommended defaults for mobile Telegram: `--width 720 --height 720 --fps 20 --duration 12` (crisp square view, ~10–15s render, ~1–2 MB MP4).
- If `render-html-video` reports that `CHROMIUM_CDP_URL` is not configured or unreachable, still send the interactive `.html` (which provides the downloadable file + automatic live HA Preview button) and inform the user briefly.

## 3. Gold-Standard Combo Delivery

For 3D tutorials and timelapses, deliver **both** the inline video and the interactive HTML together in one reply:

```text
Here is your 3D wrapping timelapse and interactive guide (drag to rotate, scrub step-by-step):

[[send_video:wrapping_timelapse.mp4 | 3D Wrapping Timelapse (Step-by-Step)]]
[[send_document:wrapping_guide_3d.html | Interactive 3D Wrapping Guide (tap Preview button or open in browser)]]
```
