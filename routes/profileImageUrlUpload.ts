/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(p => parseInt(p, 10))
  if (parts.length !== 4 || parts.some(isNaN) || parts.some(p => p < 0 || p > 255)) {
    return true // treat invalid as private/blocked
  }
  const [a, b, c, d] = parts
  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true
  // 10.0.0.0/8 (Private network)
  if (a === 10) return true
  // 172.16.0.0/12 (Private network)
  if (a === 172 && b >= 16 && b <= 31) return true
  // 192.168.0.0/16 (Private network)
  if (a === 192 && b === 168) return true
  // 169.254.0.0/16 (Link-local)
  if (a === 169 && b === 254) return true
  // 0.0.0.0/8 (Broadcast/unspecified/local)
  if (a === 0) return true
  // 100.64.0.0/10 (Carrier-grade NAT)
  if (a === 100 && b >= 64 && b <= 127) return true
  // 192.0.0.0/24 (IETF Protocol Assignments)
  if (a === 192 && b === 0 && c === 0) return true
  // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 0 && c === 2) return true
  // 198.18.0.0/15 (Benchmarking)
  if (a === 198 && b >= 18 && b <= 19) return true
  // 198.51.100.0/24 (TEST-NET-2)
  if (a === 198 && b === 51 && c === 100) return true
  // 203.0.113.0/24 (TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) return true
  // 224.0.0.0/4 (Multicast) and 240.0.0.0/4 (Reserved)
  if (a >= 224) return true

  return false
}

function expandIPv6 (ip: string): string {
  const zoneIndex = ip.indexOf('%')
  if (zoneIndex !== -1) {
    ip = ip.substring(0, zoneIndex)
  }
  
  const parts = ip.split('::')
  if (parts.length > 2) {
    return ''
  }
  
  const left = parts[0] ? parts[0].split(':') : []
  const right = parts[1] ? parts[1].split(':') : []
  
  const missingCount = 8 - (left.length + right.length)
  if (missingCount < 0) return ''
  const middle = Array(missingCount).fill('0000')
  
  const allParts = [...left, ...middle, ...right]
  
  const normalizedParts = allParts.map(part => {
    return part.padStart(4, '0').toLowerCase()
  })
  
  return normalizedParts.join(':')
}

function isPrivateIPv6 (ip: string): boolean {
  const lastColon = ip.lastIndexOf(':')
  if (lastColon !== -1) {
    const lastSegment = ip.substring(lastColon + 1)
    if (lastSegment.includes('.')) {
      return isPrivateIPv4(lastSegment)
    }
  }

  const expanded = expandIPv6(ip)
  if (expanded === '') return true

  const groups = expanded.split(':')
  
  if (expanded === '0000:0000:0000:0000:0000:0000:0000:0001') return true
  if (expanded === '0000:0000:0000:0000:0000:0000:0000:0000') return true
  
  const firstGroup = groups[0]
  if (firstGroup.startsWith('fe8') || firstGroup.startsWith('fe9') || firstGroup.startsWith('fea') || firstGroup.startsWith('feb')) {
    return true
  }

  if (firstGroup.startsWith('fc') || firstGroup.startsWith('fd')) {
    return true
  }

  if (firstGroup.startsWith('ff')) {
    return true
  }

  const isIPv4Mapped = groups.slice(0, 5).every(g => g === '0000') && (groups[5] === 'ffff' || groups[5] === '0000')
  if (isIPv4Mapped) {
    const xxxx = groups[6]
    const yyyy = groups[7]
    const a = parseInt(xxxx.substring(0, 2), 16)
    const b = parseInt(xxxx.substring(2, 4), 16)
    const c = parseInt(yyyy.substring(0, 2), 16)
    const d = parseInt(yyyy.substring(2, 4), 16)
    return isPrivateIPv4(`${a}.${b}.${c}.${d}`)
  }

  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    const hostname = parsedUrl.hostname
    if (hostname === '') {
      return false
    }

    let ips: string[] = []
    
    if (net.isIP(hostname) !== 0) {
      ips = [hostname]
    } else {
      try {
        const addresses = await dns.promises.lookup(hostname, { all: true })
        ips = addresses.map(addr => addr.address)
      } catch (err) {
        return false
      }
    }

    if (ips.length === 0) {
      return false
    }

    for (const ip of ips) {
      if (net.isIPv4(ip)) {
        if (isPrivateIPv4(ip)) {
          return false
        }
      } else if (net.isIPv6(ip)) {
        if (isPrivateIPv6(ip)) {
          return false
        }
      } else {
        return false
      }
    }

    return true
  } catch (error) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (!(await isSafeUrl(url))) {
            res.status(400)
            next(new Error('Unsafe URL: local/private addresses are not allowed'))
            return
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
