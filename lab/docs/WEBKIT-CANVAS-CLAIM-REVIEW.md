# Review: qwecvw/ps5-unix — "Canvas UAF (CVE-2026-43720)" claim

Date: 2026-12-01
Source: https://github.com/qwecvw/ps5-unix (README + server/www/canvas-exploit.html)
Claim: working WebKit Canvas UAF on PS5 FW 14.23, type confusion via heap spray,
        next step arbitrary read/write.

## What checks out

- The CVE is real: CVE-2026-43720, Apple CNA, published 2026-06-29, fixed in
  Safari 26.5.2 / iOS 18.7.10 / macOS 26.5.2 (WebKit bug 313175). CWE-416,
  CVSS 6.5 (AV:N/AC:L/PR:N/UI:R/C:N/I:N/A:H -> only availability scored).
- WebKit bug 313175 is access-restricted ("You are not authorized to access
  bug #313175"), i.e. no public trigger exists.
- PS5 14.23 ships WebKit 605.1.15, which predates the fix, so the *version*
  range is plausible.
- Their environment inventory (JIT off, no SharedArrayBuffer/WebGL, RAB
  available) matches what is independently known about the PS5 browser.

## What does NOT hold up

1. The trigger does not create a UAF. HTMLCanvasElement has a single context
   mode: once getContext('2d') succeeds, getContext('bitmaprenderer') returns
   null by spec. Their getter calls getContext('2d') *during* the outer
   getContext('bitmaprenderer') call, so the outer call returns null and the
   2d context stays alive. The script's own check then prints
   "[-] 2d context still alive" and (after 5 retries) "FAILED - UAF not
   triggered". The README's "🟢 confirmed on 14.23" is not supported by the
   code shipped in the same repository.

2. The confusion detector is a false positive machine:
       if (oldWidth !== 1337) { "RECLAIM DETECTED!" }
   A context whose state was never applied (default lineWidth = 1) also
   satisfies this. Any failure to set the marker is reported as success.

3. No primitive is ever built: after the "detect" step the page only does
   fillRect / getImageData / toDataURL on a live context. There is no
   overlapping object, no pointer leak, no forged object.

4. The README contradicts itself: it lists "Info leak" and "Forge lineDash
   Vector for arbitrary read/write" as open TODO items, while the header
   claims the exploit is confirmed working.

## Verdict

Not usable as a foothold. Treat it as unverified research notes, not as a
PoC. The real trigger for CVE-2026-43720 is not public (bug 313175 is
restricted), so it cannot be reconstructed from this repository.

## If this is pursued anyway

- Cheap check: serve the page over LAN and load it in the PS5 browser (the
  repo's own setup: dnsmasq address=/#/<pc-ip> + captive server, PS5 ->
  Settings -> User Guide). Expected result from reading the code: FAILED.
- The interesting question is not the canvas path but whether 14.23's WebKit
  605.1.15 received Sony backports for the 2026 CVE batch. That can only be
  answered with a real trigger, which is not available.
- Even a genuine WebKit UAF only yields a renderer-process foothold; the
  renderer is sandboxed too, so it lands at the same stage our current
  Luac0re foothold already occupies - but with less control (no direct
  syscall access, and their own blocker is an info leak, which our setup
  already solves via query_memory_protection).

## Relation to our project

Our current position is strictly stronger for kernel work: native code
execution in a sandboxed process, arbitrary syscall invocation, a working
kqueue/job laboratory, and a memory-map oracle. A WebKit UAF without a public
trigger adds nothing to that. Park it.
