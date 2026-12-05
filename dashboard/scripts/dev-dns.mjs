#!/usr/bin/env node
// A DNS server for development and tests that answers TXT queries, over UDP and TCP, from a JSON file mapping names
// to TXT strings ({"_carrack-verification.example.com": ["carrack-verification=..."]}). The file is read on every
// query, so a test publishes a record by writing it. Usage: dev-dns.mjs <port> <records.json>
import { createSocket } from 'node:dgram'
import { existsSync, readFileSync } from 'node:fs'
import { createServer } from 'node:net'

const [port, file] = [Number(process.argv[2]), process.argv[3]]
const TXT = 16

function records() {
  try {
    return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {}
  } catch {
    return {}
  }
}

function answer(query) {
  let offset = 12
  const labels = []
  while (query[offset] !== 0) {
    labels.push(query.subarray(offset + 1, offset + 1 + query[offset]).toString('ascii'))
    offset += query[offset] + 1
  }
  const question = query.subarray(12, offset + 5)
  const type = query.readUInt16BE(offset + 1)
  const values = type === TXT ? (records()[labels.join('.').toLowerCase()] ?? []) : []
  const header = Buffer.alloc(12)
  header.writeUInt16BE(query.readUInt16BE(0), 0)
  header.writeUInt16BE(0x8400 | (query.readUInt16BE(2) & 0x0100), 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(values.length, 6)
  const answers = values.map((value) => {
    const text = Buffer.from(value)
    const rr = Buffer.alloc(12)
    rr.writeUInt16BE(0xc00c, 0)
    rr.writeUInt16BE(TXT, 2)
    rr.writeUInt16BE(1, 4)
    rr.writeUInt32BE(0, 6)
    rr.writeUInt16BE(text.length + 1, 10)
    return Buffer.concat([rr, Buffer.from([text.length]), text])
  })
  return Buffer.concat([header, question, ...answers])
}

const udp = createSocket('udp4')
udp.on('message', (message, peer) => udp.send(answer(message), peer.port, peer.address))
udp.bind(port, '127.0.0.1')
createServer((socket) => {
  let pending = Buffer.alloc(0)
  socket.on('data', (data) => {
    pending = Buffer.concat([pending, data])
    while (pending.length >= 2 && pending.length >= 2 + pending.readUInt16BE(0)) {
      const reply = answer(pending.subarray(2, 2 + pending.readUInt16BE(0)))
      pending = pending.subarray(2 + pending.readUInt16BE(0))
      const length = Buffer.alloc(2)
      length.writeUInt16BE(reply.length)
      socket.write(Buffer.concat([length, reply]))
    }
  })
}).listen(port, '127.0.0.1')
console.log(`dev DNS on 127.0.0.1:${port}, records from ${file}`)
