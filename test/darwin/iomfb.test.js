// IOMobileFramebuffer presentation through the browser GPU Worker
// (BrowserPresentSink -> hosts/metal display.rs -> WebGPU OffscreenCanvas):
// runs `iomfb` as mobile (uid 501, signed as splashboardd with
// iomfb.entitlements), exercising panel-sized BGRA IOSurface swap onto the
// browser canvas, IODataQueue frame-info notifications, power off/on panel
// toggles, and swap cancellation/abort semantics.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';
import { ROOT_OWNED, tarWithXattrs } from '../fixtures/xattr-tar.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-iomfb'], timeout: 1200 };

export default async function (t) {
  const { check, eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-iomfb.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-iomfb/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const el = document.createElement('canvas');
  el.width = 64;
  el.height = 16;
  document.body.appendChild(el);
  const canvas = el.transferControlToOffscreen();
  // Non-strict: `iomfb` intentionally submits multi-layer and zero-layer swaps
  // whose blending/background the page display sink reports as unimplemented.
  const sys = new System({
    baseUrl: t.baseUrl,
    arch: 'aarch64',
    darwin: { boot, disk0, strict: false, metal: { canvas } },
    debug: t.debug(),
  });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  const body = new Uint8Array(await (await fetch(t.work('darwin-iomfb/iomfb'))).arrayBuffer());
  fs.addTar(tarWithXattrs('private/var/tmp/gex-darwin-iomfb', body, ROOT_OWNED));
  try {
    await timeout(sys.boot(), 240000, 'boot');
    const r = await timeout(sys.run(['/var/tmp/gex-darwin-iomfb'], { uid: 501, gid: 501 }), 800000, 'iomfb');
    await t.saveFile('console.txt', sys.state.console);
    const ctx = `stderr: ${r.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-4000)}`;
    eq('iomfb output', r.stdout, 'iomfb ok\n', ctx);
    eq('iomfb status', r.code, 0, r.signal ? `signal ${r.signal}` : ctx);
    const con = sys.state.console;
    check('no GPU Worker failure or trap', !/GPU Worker (device error|trapped|failed)/.test(con), ctx);
    check('panel power toggles succeeded on browser canvas', !con.includes("turning the embedder's panel"), ctx);
    check('initial single-layer BGRA swap presented cleanly', !con.includes('presenting swap 1 on the embedder'), ctx);
    const unexpected = con.split('\n').filter((l) =>
      l.includes('Darwin: not implemented:')
      && !l.includes('a frame of 2 layers:')
      && !l.includes('a frame with no layer on the glass:'));
    eq('no unexpected Darwin unimplemented reports', unexpected, [], ctx);
  } finally {
    await sys.shutdown().catch(() => {});
    el.remove();
  }
}
