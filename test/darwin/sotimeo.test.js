// SO_RCVTIMEO and SO_SNDTIMEO in the page (tests/darwin/src/sotimeo.c, the
// `darwin-dyn` image's): each sleep of a blocking receive or send lasts its
// socket's time at most (sbwait's msleep), then the call ends with
// EWOULDBLOCK, or a send with what it put in; set and read back as
// sooptcopyin_timeval and sooptcopyout_timeval have them; an accepted
// socket has none of its listener's, and accept's sleep none at all. The
// page's waits time out as gexc's do.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';
import { ROOT_OWNED, tarWithXattrs } from '../fixtures/xattr-tar.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-dyn'], timeout: 900 };

const PROG = '/var/tmp/gex-darwin-sotimeo';

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-dyn.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-dyn/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, disk0, strict: true }, debug: t.debug() });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  const body = new Uint8Array(await (await fetch(t.work('darwin-dyn/sotimeo'))).arrayBuffer());
  fs.addTar(tarWithXattrs(`private${PROG}`, body, ROOT_OWNED));
  await timeout(sys.boot(), 240000, 'boot');
  const native = image.native.sotimeo;
  eq("gexc's run", [native.stdout, native.status], ['sotimeo ok\n', 0]);
  const r = await timeout(sys.run([PROG]), 600000, 'sotimeo');
  await t.saveFile('console.txt', sys.state.console);
  eq('its receives and sends time out, as in gexc', r.stdout, native.stdout, `stderr: ${r.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-3000)}`);
  eq('and it ends', r.code, 0, r.signal ? `signal ${r.signal}` : '');
  await sys.shutdown();
}
