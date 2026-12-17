const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const app = express();
app.use(cors());

app.get('/', (req, res) => {
  res.send('Lumina Video Downloader Server is Running!');
});

app.get('/api/download', (req, res) => {
  const { url, format = 'mp4', quality = '720' } = req.query;
  if (!url) return res.status(400).send('URL is required');

  const isAudio = format === 'mp3' || quality === 'audio';
  const ext = isAudio ? 'mp3' : 'mp4';
  const filename = `LuminaStock_${Date.now()}.${ext}`;

  const args = [
    '--no-playlist',
    '--no-warnings',
    '--extractor-args', 'youtube:player_client=ios,android,mweb,web',
    '-o', '-'
  ];

  // Read-only /etc/secrets/cookies.txt এরর এড়াতে ফাইলটি /tmp/cookies.txt-এ কপি করে ব্যবহার করা হচ্ছে
  const secretCookiesPath = '/etc/secrets/cookies.txt';
  const localCookiesPath = path.join(__dirname, 'cookies.txt');
  const tmpCookiesPath = '/tmp/cookies.txt';

  try {
    if (fs.existsSync(secretCookiesPath)) {
      fs.copyFileSync(secretCookiesPath, tmpCookiesPath);
      args.push('--cookies', tmpCookiesPath);
    } else if (fs.existsSync(localCookiesPath)) {
      fs.copyFileSync(localCookiesPath, tmpCookiesPath);
      args.push('--cookies', tmpCookiesPath);
    }
  } catch (err) {
    console.error('Cookie copy error:', err);
  }

  if (isAudio) {
    args.push('-f', 'bestaudio/best', '--extract-audio', '--audio-format', 'mp3');
  } else {
    args.push('-f', `best[height<=${quality}][ext=mp4]/best[height<=${quality}]/best[ext=mp4]/best`);
  }

  args.push(url);

  const yt = spawn('yt-dlp', args);
  let headersSent = false;
  let errorOutput = '';

  yt.stdout.on('data', (chunk) => {
    if (!headersSent) {
      headersSent = true;
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('Content-Type', isAudio ? 'audio/mpeg' : 'video/mp4');
    }
    res.write(chunk);
  });

  yt.stderr.on('data', (data) => {
    errorOutput += data.toString();
    console.error(`yt-dlp stderr: ${data}`);
  });

  yt.on('close', (code) => {
    if (headersSent) {
      res.end();
    } else {
      res.status(500).send(`Download failed: ${errorOutput || 'No data received from server.'}`);
    }
  });

  req.on('close', () => {
    if (!yt.killed) yt.kill();
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
