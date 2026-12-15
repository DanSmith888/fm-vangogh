# GPU acceleration (wgpu + WGSL)

Status: implemented. PBKDF2 runs on the GPU, the correctness check on the CPU.
Validated on an RTX 2080 SUPER via Vulkan; the derived keys match the CPU oracle.

CPU is the default. Each guess is one PBKDF2-HMAC-SHA1 (18000 iterations) plus a
short trial decrypt; native CPU does ~260/s per core. GPUs do PBKDF2-SHA1 orders
of magnitude faster, so the GPU path is where real throughput comes from.

## Approach

One WGSL compute shader, run through wgpu, so a single codebase targets both of
my machines:

- Apple Silicon (my Mac): Metal backend.
- NVIDIA RTX 2080 SUPER (Linux box): Vulkan backend.

No CUDA or OpenCL SDK is needed to build, and wgpu picks the backend at runtime.

## Why not stock hashcat

EAR's KDF is hashcat mode 12000 (PBKDF2-HMAC-SHA1), but EAR stores no verifier
hash: a candidate is confirmed by deriving the key, decrypting a sector, and
recognising structured plaintext. hashcat compares against a stored hash and
cannot do that decrypt-and-inspect step, and a custom hashcat module would need a
full hashcat source rebuild. wgpu keeps everything in one shippable binary.

## Shader design

The kernel (shaders/pbkdf2.wgsl) does PBKDF2-HMAC-SHA1(password UTF-16LE, salt,
18000) per candidate and returns the 32-byte AES key. The host uploads a batch of
candidates, reads the keys back, and confirms on the CPU: a cheap max-bin gate
(correct key >~100 repeated bytes over 256, wrong key <~15) then the version-string
check. Keeping AES and the check on the CPU keeps the shader to just SHA1/HMAC/PBKDF2
and reuses the proven CPU verify. Passwords up to 32 characters go to the GPU; longer
ones fall back to the CPU.

## Benchmark and where we stand

Measured on an RTX 2080 SUPER (Vulkan), 18000 iterations, dkLen=32 (2 blocks):

- GPU: ~110,000 candidates/sec steady state (1,000,000-candidate mask in ~9s).
- CPU: ~6,100 candidates/sec (24 threads). GPU is ~18x the CPU.

Small runs show a lower rate (a few tens of thousands/sec) because GPU init and the
first batch are fixed overhead; the rate climbs to steady state on larger runs.

The SHA1 kernel is fully unrolled with register-resident word variables (no dynamic
array indexing, no per-round branches), generated into shaders/pbkdf2.wgsl. Before
that unroll the kernel did ~20,800/sec; the unroll gave ~5.3x.

Reference: hashcat `-m 12000` (PBKDF2-HMAC-SHA1) benchmarks at 1000 iterations, 1
block. The 2080 SUPER does ~5,164,900 H/s there. Our workload is 2 blocks x 18000
iters = 36x the benchmark work, so a hashcat-tuned kernel would expect
~5,164,900 / 36 ~= 143,000 candidates/sec. At ~110,000/sec we are at ~77% of that,
which is strong for a portable compute shader (naive kernels usually land at 5-20%).
We precompute the HMAC ipad/opad states per candidate and fully unroll SHA1. The
remaining gap to hashcat is toolchain (naga/SPIR-V vs hand-tuned per-vendor OpenCL,
no funnel-shift intrinsic) and occupancy tuning.

Scaled expectations for Apple Silicon (hashcat-tuned, same 36x scaling):
M1 Ultra ~68,000/sec, M3 Pro ~33,000/sec. Our portable kernel would run at roughly
the same fraction of those, pending a real run on the Mac.

Sources: hashcat benchmark gists (epixoip, Chick3nman) and hashcat.net forum threads
on mode 12000 iteration semantics.
