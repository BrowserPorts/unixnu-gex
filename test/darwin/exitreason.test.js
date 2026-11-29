// Exit reasons in the page (tests/darwin/src/exitreason.c, the
// `darwin-dyn` image's): a process's own exit, abort_with_payload and
// terminate_with_payload of itself, and the reasons other processes give
// its spawned child (kill's build_signal_reason, terminate_with_reason's
// userspace reason), which go through the global kernel's process table
// with the signal, as gexc gives them.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';
import { ROOT_OWNED, tarWithXattrs } from '../fixtures/xattr-tar.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-dyn'], timeout: 900 };

const PROG = '/var/tmp/gex-darwin-exitreason';

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-dyn.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-dyn/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, disk0, strict: true }, debug: t.debug() });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  const body = new Uint8Array(await (await fetch(t.work('darwin-dyn/exitreason'))).arrayBuffer());
  fs.addTar(tarWithXattrs(`private${PROG}`, body, ROOT_OWNED));
  await timeout(sys.boot(), 240000, 'boot');
  const native = image.native.exitreason;
  eq("gexc's run", [native.stdout, native.status], ['exitreason ok\n', 0]);
  const r = await timeout(sys.run([PROG]), 600000, 'exitreason');
  await t.saveFile('console.txt', sys.state.console);
  eq('the reasons, as in gexc', r.stdout, native.stdout, `stderr: ${r.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-3000)}`);
  eq('and it ends', r.code, 0, r.signal ? `signal ${r.signal}` : '');
  await sys.shutdown();
}
