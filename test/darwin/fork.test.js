// fork in the page (tests/darwin/src/fork.c, the `darwin-dyn` image's):
// the child is a Worker of its own holding a copy of its parent's memory,
// its kernel its parent's call made (its task, its map's entries and
// their objects, its memory map, carried); the parent gets the child's
// pid once the child's task is enabled, the child zero with the parent
// as its parent; the child has the descriptors but not the kqueue nor
// one opened O_CLOFORK, a task whose ports work and thread calls of its
// own, and its end is the parent's to collect. The program checks these
// itself, by kern_fork.c's rules (gexc's run of it is the named suite's).
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';
import { ROOT_OWNED, tarWithXattrs } from '../fixtures/xattr-tar.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-dyn'], timeout: 900 };

const PROG = '/var/tmp/gex-darwin-fork';

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-dyn.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-dyn/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, disk0, strict: true }, debug: t.debug() });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  const body = new Uint8Array(await (await fetch(t.work('darwin-dyn/fork'))).arrayBuffer());
  fs.addTar(tarWithXattrs(`private${PROG}`, body, ROOT_OWNED));
  await timeout(sys.boot(), 240000, 'boot');
  const r = await timeout(sys.run([PROG]), 800000, 'fork');
  await t.saveFile('console.txt', sys.state.console);
  eq("the parent's and the child's checks", r.stdout, 'fork ok\n', `stderr: ${r.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-3000)}`);
  eq('and it ends', r.code, 0, r.signal ? `signal ${r.signal}` : '');
  await sys.shutdown();
}
