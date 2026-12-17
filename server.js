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
    '--extractor-args', 'youtube:player_client=ios,android,mweb',
    '-o', '-'
  ];

  // যদি সার্ভারে cookies.txt ফাইল থাকে, তবে সেটি স্বয়ংক্রিয়ভাবে ব্যবহার করবে (বট-চেক এড়াতে)
  const secretCookiesPath = '/etc/secrets/cookies.txt';
  const localCookiesPath = path.join(__dirname, 'cookies.txt');
  const cookiesPath = fs.existsSync(secretCookiesPath) ? secretCookiesPath : localCookiesPath;
  if (fs.existsSync(cookiesPath)) {
    args.push('--cookies', cookiesPath);
  }

  if (isAudio) {
    args.push('-f', 'bestaudio', '--extract-audio', '--audio-format', 'mp3');
  } else {
    args.push('-f', `best[height<=${quality}][ext=mp4]/best[ext=mp4]/best`);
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
