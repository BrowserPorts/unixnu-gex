// Metal through the browser GPU Worker (hosts/metal + hosts/browser/src/metal.rs):
// runs `metalwire` (direct WebMetal wire requests over IOGPU) and `metal` (full
// Metal.framework -> AGXMetalA10.bundle/WebMetal -> IOGPU -> GPU Worker ->
// WebGPU compute, blit, texture upload/readback, and IOSurface texture) inside
// a Darwin System with `darwin: { ..., metal: { canvas } }`.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';
import { ROOT_FILE, ROOT_OWNED, tarWithXattrs } from '../fixtures/xattr-tar.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-metal'], timeout: 1800 };

const PLUGIN = 'System/Library/Extensions/AGXMetalA10.bundle';

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-metal.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-metal/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const el = document.createElement('canvas');
  el.width = 64;
  el.height = 16;
  document.body.appendChild(el);
  const canvas = el.transferControlToOffscreen();
  const sys = new System({
    baseUrl: t.baseUrl,
    arch: 'aarch64',
    // Strict on every unimplemented call; `allowStandIn` permits browser-only
    // stand-ins such as the Worker busy-time thread CPU clock.
    darwin: { boot, disk0, strict: true, allowStandIn: true, metal: { canvas } },
    debug: t.debug(),
  });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  for (const name of ['metalwire', 'metal']) {
    const body = new Uint8Array(await (await fetch(t.work(`darwin-metal/${name}`))).arrayBuffer());
    fs.addTar(tarWithXattrs(`private/var/tmp/gex-darwin-${name}`, body, ROOT_OWNED));
  }
  for (const f of image.bundle) {
    const body = new Uint8Array(await (await fetch(t.work(`darwin-metal/bundle/${f}`))).arrayBuffer());
    const exe = f === 'WebMetal';
    fs.addTar(tarWithXattrs(`${PLUGIN}/${f}`, body, exe ? ROOT_OWNED : ROOT_FILE, exe ? 0o755 : 0o644));
  }
  try {
    await timeout(sys.boot(), 240000, 'boot');
    const mw = await timeout(sys.run(['/var/tmp/gex-darwin-metalwire']), 800000, 'metalwire');
    const mwCtx = `stderr: ${mw.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-4000)}`;
    eq('metalwire output', mw.stdout, 'metalwire ok\n', mwCtx);
    eq('metalwire status', mw.code, 0, mw.signal ? `signal ${mw.signal}` : mwCtx);

    const mt = await timeout(sys.run(['/var/tmp/gex-darwin-metal']), 800000, 'metal');
    await t.saveFile('console.txt', sys.state.console);
    const mtCtx = `stderr: ${mt.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-4000)}`;
    eq('metal output', mt.stdout, 'metal AGXA10XDevice 8dd26b24238872f1\n', mtCtx);
    eq('metal status', mt.code, 0, mt.signal ? `signal ${mt.signal}` : mtCtx);
  } finally {
    await sys.shutdown().catch(() => {});
    el.remove();
  }
}
