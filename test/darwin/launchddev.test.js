// launchd as the page's first process booting as a web device (the
// `darwin-dyn` image's copy of GEX_TEST_WEB_DEVICE's public files, the
// device the disk0 image was made for, given as System's darwin.device):
// its identity in /chosen, its NVRAM the system's, which the global kernel
// boots once (IODTNVRAM's start and AppleImage4's nonce magazine) and
// keeps; libignition's stages must be gexc's boot of it as that device,
// line for line, its graft of the boot cryptexes by the device's own AP
// ticket among them.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-dyn'], timeout: 1200 };

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-dyn.json'))).json();
  const native = image.native.launchdDevice;
  if (!native) return t.skip('no web device (GEX_TEST_WEB_DEVICE) for the darwin-dyn image');
  t.check("gexc's boot as the web device reached libignition", native.ignition.length > 0, JSON.stringify(native).slice(0, 2000));
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-dyn/boot/${f}`))]));
  const device = Object.fromEntries(native.device.map((f) => [f, new URL(t.work(`darwin-dyn/device/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, disk0, device, strict: true }, debug: t.debug() });
  // The whole console, as it is said: the system's state keeps only its
  // last part, and one report can be longer than that.
  let said = '';
  sys.addEventListener('console', (e) => {
    said += e.text;
  });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  await timeout(sys.boot(['/sbin/launchd']), 240000, 'boot');
  const ended = new Promise((r) => {
    const look = () => (sys.state.init ? r(sys.state.init) : setTimeout(look, 500));
    look();
  });
  const st = await timeout(ended, 900000, 'launchd');
  await t.saveFile('console.txt', said);
  const lines = said.split('\n');
  eq("libignition's stages, as in gexc's boot as the web device", lines.filter((l) => l.startsWith('libignition: ')), native.ignition);
  eq("the Darwin kernel's reports, as gexc's", lines.filter((l) => l.includes('Darwin: not implemented: ')).map((l) => l.slice(l.indexOf('not implemented: '))), native.unimplemented);
  // Its status as gexc's: a death by a signal is 128 and its number.
  eq('and its end', st.code, native.status, JSON.stringify(st));
  await sys.shutdown().catch(() => {});
}
