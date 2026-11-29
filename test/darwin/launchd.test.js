// launchd as the page's first process (the `darwin-root` image's
// /sbin/launchd, pid 1, the page's init): it starts as gexc starts it,
// with the kernel's mounts alone, as root, in the kernel's group and
// session, its region empty for its dyld to map, and boots as gexc's
// boot of it does with no web device: libignition's stages line for line
// (its preboot mount, its graft of the boot cryptexes), the Darwin
// kernel's reports, and its end.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-dyn'], timeout: 1200 };

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-dyn.json'))).json();
  const native = image.native.launchd;
  t.check("gexc's boot from launchd reached libignition", native.ignition.length > 0, JSON.stringify(native));
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-dyn/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, disk0, strict: true }, debug: t.debug() });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  await timeout(sys.boot(['/sbin/launchd']), 240000, 'boot');
  const ended = new Promise((r) => {
    const look = () => (sys.state.init ? r(sys.state.init) : setTimeout(look, 500));
    look();
  });
  const st = await timeout(ended, 900000, 'launchd');
  await t.saveFile('console.txt', sys.state.console);
  const lines = sys.state.console.split('\n');
  eq("libignition's stages, as in gexc's boot", lines.filter((l) => l.startsWith('libignition: ')), native.ignition);
  eq("the Darwin kernel's reports, as gexc's", lines.filter((l) => l.includes('Darwin: not implemented: ')).map((l) => l.slice(l.indexOf('not implemented: '))), native.unimplemented);
  // Its status as gexc's: a death by a signal is 128 and its number.
  eq('and its end', st.code, native.status, JSON.stringify(st));
  await sys.shutdown().catch(() => {});
}
