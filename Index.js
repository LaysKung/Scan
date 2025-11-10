// index.js
import { Client, GatewayIntentBits, EmbedBuilder, ButtonBuilder, ActionRowBuilder, ButtonStyle, Partials } from 'discord.js';
import dotenv from 'dotenv';
import fetch from 'node-fetch';
import dns from 'dns/promises';
import { URL } from 'url';

dotenv.config();

const client = new Client({
  intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMessages, GatewayIntentBits.MessageContent],
  partials: [Partials.Channel],
});

client.once('ready', () => {
  console.log(`✅ Logged in as ${client.user.tag}`);
});

function isIPv4Private(ip) {
  // ip as string e.g. "192.168.1.1"
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const [a, b] = parts.map(n => parseInt(n, 10));
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local
  return false;
}

function isIPv6Private(ip) {
  // basic checks for ::1 (loopback) and fc00::/7 (ULA)
  if (!ip.includes(':')) return false;
  if (ip === '::1') return true;
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA
  return false;
}

async function resolveHostInfo(hostname) {
  const info = { addresses: [], ptrs: [] };
  try {
    // lookup all A/AAAA records
    const records = await dns.lookup(hostname, { all: true });
    info.addresses = records.map(r => ({ address: r.address, family: r.family }));
  } catch (e) {
    // ignore lookup error, maybe no A/AAAA
  }

  // try resolve from A and AAAA separately for more details
  try {
    const aRecords = await dns.resolve4(hostname);
    aRecords.forEach(ip => {
      if (!info.addresses.some(x => x.address === ip)) info.addresses.push({ address: ip, family: 4 });
    });
  } catch {}

  try {
    const aaaa = await dns.resolve6(hostname);
    aaaa.forEach(ip => {
      if (!info.addresses.some(x => x.address === ip)) info.addresses.push({ address: ip, family: 6 });
    });
  } catch {}

  // try reverse lookup for each IP (may fail)
  for (const a of info.addresses) {
    try {
      const ptr = await dns.reverse(a.address);
      info.ptrs.push({ ip: a.address, ptr: ptr.join(', ') });
    } catch {
      info.ptrs.push({ ip: a.address, ptr: null });
    }
  }

  return info;
}

async function passiveScan(url) {
  const result = { ok: false, status: null, timeMs: null, securityHeaders: {}, hasRobots: false, host: null, dnsInfo: null };

  // normalize
  const parsed = new URL(url);
  result.host = parsed.hostname;

  // DNS / IP info first (non-invasive)
  try {
    result.dnsInfo = await resolveHostInfo(result.host);
  } catch (e) {
    result.dnsInfo = null;
  }

  // HTTP GET (passive)
  try {
    const start = Date.now();
    const res = await fetch(url, { method: 'GET', redirect: 'follow', timeout: 10000 });
    result.timeMs = Date.now() - start;
    result.status = res.status;
    result.ok = res.ok;

    const hdr = name => res.headers.get(name);
    result.securityHeaders = {
      csp: hdr('content-security-policy'),
      hsts: hdr('strict-transport-security'),
      x_frame: hdr('x-frame-options'),
      x_cto: hdr('x-content-type-options'),
      referrer: hdr('referrer-policy'),
    };

    // robots.txt check
    try {
      const robotsUrl = new URL('/robots.txt', url).href;
      const rres = await fetch(robotsUrl, { method: 'GET', timeout: 5000 });
      result.hasRobots = rres.ok;
    } catch {
      result.hasRobots = false;
    }
  } catch (err) {
    // Could be timeout or fetch failure
    throw err;
  }

  return result;
}

client.on('messageCreate', async (message) => {
  if (message.author.bot) return;
  if (message.content === '!scanner') {

    const embed = new EmbedBuilder()
      .setColor('#ff0000')
      .setAuthor({ name: 'Red Cyber Security', iconURL: 'https://i.imgur.com/yourlogo.png' })
      .setTitle('Red Cyber Web Scanner')
      .setDescription('🌐 เครื่องมือสแกนเว็บไซต์ เพียงมีลิงก์เว็บที่อยากตรวจสอบ')
      .setImage('https://i.imgur.com/yourimage.png')
      .setFooter({ text: '© Red Cyber Scanner 2025' })
      .setTimestamp();

    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId('check_web')
        .setLabel('Check Web')
        .setStyle(ButtonStyle.Primary)
        .setEmoji('📡'),

      new ButtonBuilder()
        .setCustomId('check_sql')
        .setLabel('Check SQL/XSS')
        .setStyle(ButtonStyle.Danger)
        .setEmoji('💀')
    );

    await message.channel.send({ embeds: [embed], components: [row] });
  }
});

client.on('interactionCreate', async (interaction) => {
  if (!interaction.isButton()) return;

  if (interaction.customId === 'check_web') {
    await interaction.reply({ content: '🔍 กรุณาส่งลิงก์เว็บไซต์ที่ต้องการสแกน (ตัวอย่าง: https://example.com)', ephemeral: true });

    const filter = m => m.author.id === interaction.user.id;
    const collector = interaction.channel.createMessageCollector({ filter, max: 1, time: 30000 });

    collector.on('collect', async (m) => {
      let url = m.content.trim();
      try {
        if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
        new URL(url);
      } catch {
        return m.reply({ content: '❌ ลิงก์ไม่ถูกต้อง — กรุณาส่ง URL ที่ถูกต้อง (เช่น https://example.com)' });
      }

      await m.reply('⚙️ เริ่มตรวจแบบ passive (รวม DNS/IP)...');

      try {
        const report = await passiveScan(url);

        // compose IP & DNS field text
        let ipText = 'ไม่สามารถ resolve ได้';
        if (report.dnsInfo && report.dnsInfo.addresses.length > 0) {
          ipText = report.dnsInfo.addresses.map(a => {
            const privateFlag = (a.family === 4 && isIPv4Private(a.address)) || (a.family === 6 && isIPv6Private(a.address));
            return `• ${a.address} (v${a.family}) ${privateFlag ? '— Private/Local' : ''}`;
          }).join('\n');
        }

        let ptrText = '';
        if (report.dnsInfo && report.dnsInfo.ptrs.length > 0) {
          ptrText = report.dnsInfo.ptrs.map(p => `• ${p.ip} → ${p.ptr ?? '— (no PTR)'}`).join('\n');
        }

        const embed = new EmbedBuilder()
          .setTitle('Scan Result')
          .setDescription(`ผลการตรวจแบบ passive สำหรับ ${url}`)
          .addFields(
            { name: 'Status', value: report.status ? String(report.status) : '—', inline: true },
            { name: 'Response time', value: report.timeMs ? `${report.timeMs} ms` : '—', inline: true },
            { name: 'robots.txt', value: report.hasRobots ? 'มี' : 'ไม่มี', inline: true },
          )
          .addFields(
            { name: 'IP / Addresses', value: ipText, inline: false },
            { name: 'PTR (reverse DNS)', value: ptrText || '—', inline: false },
            { name: 'CSP', value: report.securityHeaders.csp ? '✅' : '❌', inline: true },
            { name: 'HSTS', value: report.securityHeaders.hsts ? '✅' : '❌', inline: true },
            { name: 'X-Frame-Options', value: report.securityHeaders.x_frame ? '✅' : '❌', inline: true },
          )
          .setTimestamp();

        await m.reply({ embeds: [embed] });
      } catch (err) {
        console.error(err);
        await m.reply({ content: '❌ เกิดข้อผิดพลาดขณะสแกน (timeout หรือไม่สามารถเข้าถึงเว็บได้)' });
      }
    });

    collector.on('end', (collected) => {
      if (collected.size === 0) {
        interaction.followUp({ content: '⏳ หมดเวลาในการส่งลิงก์ (30 วินาที)', ephemeral: true });
      }
    });
  }

  if (interaction.customId === 'check_sql') {
    await interaction.reply('💀 ฟีเจอร์สแกน SQL/XSS เป็นเชิงลึก — ต้องมีสิทธิ์และจะต้องตั้งค่าเพิ่มเติม ถ้าต้องการให้ผมอธิบาย/ตั้งค่า OWASP ZAP หรือเชื่อม API บอกได้ครับ', { ephemeral: true });
  }
});

client.login(process.env.TOKEN);