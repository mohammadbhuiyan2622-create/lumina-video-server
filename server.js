const express = require('express');
const cors = require('cors');
const { spawn } = require('child_process');

const app = express();
app.use(cors());

app.get('/', (req, res) => {
  res.send('Lumina Stock Video Server is Running!');
});

app.get('/api/download', (req, res) => {
  const { url, format, quality } = req.query;
  if (!url) return res.status(400).send('URL is required');

  const isAudio = format === 'mp3';
  const ext = isAudio ? 'mp3' : 'mp4';
  res.setHeader('Content-Disposition', `attachment; filename="LuminaStock_${Date.now()}.${ext}"`);
  res.setHeader('Content-Type', isAudio ? 'audio/mpeg' : 'video/mp4');

  let args = [];
  if (isAudio) {
    args = ['-x', '--audio-format', 'mp3', '-o', '-', url];
  } else {
    const q = quality || '720';
    args = ['-f', `best[height<=${q}][ext=mp4]/best[ext=mp4]/best`, '-o', '-', url];
  }

  const ytdlp = spawn('yt-dlp', args);
  ytdlp.stdout.pipe(res);

  ytdlp.stderr.on('data', (data) => console.error(`stderr: ${data}`));
  ytdlp.on('close', (code) => {
    if (code !== 0 && !res.headersSent) {
      res.status(500).send('Download failed');
    }
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
