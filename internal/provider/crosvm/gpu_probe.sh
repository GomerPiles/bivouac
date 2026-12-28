#!/bin/bash
set -euo pipefail
work=$(mktemp -d)
image=
cleanup() {
    rm -rf -- "$work"
    if [[ -n $image ]]; then docker image rm "$image" >/dev/null; fi
}
trap cleanup EXIT
cd "$work"

# Extract just the pinned Linux binding. No npm lifecycle scripts or checkout.
curl -qfsS --max-time 90 --max-filesize 134217728 -o webgpu.tgz https://registry.npmjs.org/webgpu/-/webgpu-0.6.2.tgz
sha512sum --check --status <<'HASH'
dcbe067e6a892ef6142045899e011063ed87422525005920f3e3fc3430e3dd7c798471c814efebf095beca77ea063ee41cde266e7c0eef8b81fa5ad1b4b869e1  webgpu.tgz
HASH
tar -xzf webgpu.tgz --strip-components=3 package/dist/linux-x64/dawn.node

# Build a scratch image from the guest. Only CDI supplies the ICD and render node.
cp /opt/actions-runner/externals/node24/bin/node node
ldd node dawn.node /lib/x86_64-linux-gnu/libvulkan.so.1 /opt/ci-gpu/libvulkan_gfxstream.so |
    awk '$2 == "=>" && $3 ~ /^\/(usr\/)?lib\// {sub("^/usr/lib/", "/lib/", $3); print $3}' |
    sort -u > libraries
cat > probe.js <<'JS'
const abrupt = process.argv[2] === 'abrupt';
if (!abrupt) {
    const child = require('node:child_process').spawnSync(process.execPath, [__filename, 'abrupt'],
        {encoding: 'utf8', timeout: 30000});
    if (child.error || child.signal !== 'SIGKILL' || child.stdout !== 'mapped\n') process.exit(105);
}

const {create, globals} = require('/dawn.node');
Object.assign(globalThis, globals);

async function check() {
    const gpu = create(['backend=vulkan']);
    for (let i = 0; i < 3; ++i) {
        const adapter = await gpu.requestAdapter();
        if (!adapter || adapter.info.isFallbackAdapter ||
            !/gfxstream/i.test(adapter.info.device) ||
            /swiftshader|llvmpipe|lavapipe|software/i.test(adapter.info.device)) {
            process.exit(101);
        }
        const device = await adapter.requestDevice();
        device.lost.then(info => {
            if (info.reason !== 'destroyed') process.exit(102);
        });
        device.onuncapturederror = () => process.exit(103);
        for (const size of [65536, 256, 4096, 6144, 1048576, 4194304]) {
            await transfer(device, size, 37 + i);
        }
        device.destroy();
        if ((await device.lost).reason !== 'destroyed') process.exit(102);
    }
    console.log('gfxstream-readback-ok');
}

async function transfer(device, size, seed) {
    // MAP_WRITE exercises the coherent upload heap even when device allocation works.
    const src = device.createBuffer({size, mappedAtCreation: true,
        usage: GPUBufferUsage.MAP_WRITE | GPUBufferUsage.COPY_SRC});
    new Uint32Array(src.getMappedRange()).fill(seed);
    src.unmap();
    const data = device.createBuffer({size,
        usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC});
    const dst = device.createBuffer({size, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST});
    const module = device.createShaderModule({code: `
        @group(0) @binding(0) var<storage, read_write> words: array<u32>;
        @compute @workgroup_size(64) fn main(@builtin(global_invocation_id) id: vec3u) {
            words[id.x] = 3u * words[id.x] + id.x;
        }`});
    const pipeline = await device.createComputePipelineAsync({layout: 'auto', compute: {module}});
    const encoder = device.createCommandEncoder();
    encoder.copyBufferToBuffer(src, 0, data, 0, size);
    const pass = encoder.beginComputePass();
    pass.setPipeline(pipeline);
    pass.setBindGroup(0, device.createBindGroup({layout: pipeline.getBindGroupLayout(0),
        entries: [{binding: 0, resource: {buffer: data}}]}));
    pass.dispatchWorkgroups(size / (4 * 64));
    pass.end();
    encoder.copyBufferToBuffer(data, 0, dst, 0, size);
    device.queue.submit([encoder.finish()]);
    await dst.mapAsync(GPUMapMode.READ);
    if (!new Uint32Array(dst.getMappedRange()).every((word, i) => word === 3 * seed + i)) {
        process.exit(104);
    }
    if (abrupt) {
        // Leave a verified readback mapped across process death, then retry in the parent.
        require('node:fs').writeSync(1, 'mapped\n');
        process.kill(process.pid, 'SIGKILL');
    }
    dst.unmap();
    dst.destroy();
    data.destroy();
    src.destroy();
}

check().catch(() => process.exit(103));
JS

image=$(tar -chf - node dawn.node probe.js /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libvulkan.so.1 -T libraries |
    docker import -)
docker run --rm --pull=never --network=none --device ci.local/gpu=all "$image" /node /probe.js
