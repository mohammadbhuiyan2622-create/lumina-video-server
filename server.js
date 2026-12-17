
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

const app = express();

app.use(cors());
app.use(express.json());

app.get('/', (req, res) => {
  res.send('Lumina Video Downloader Server is Running!');
});

app.get('/api/download', async (req, res) => {
  const { url, format = 'mp4', quality = '720' } = req.query;

  if (!url) {
    return res.status(400).send('URL is required');
  }

  // Validate YouTube URL
  let videoUrl;

  try {
    videoUrl = new URL(url);

    const host = videoUrl.hostname.toLowerCase();

    const allowed =
      host === 'youtube.com' ||
      host.endsWith('.youtube.com') ||
      host === 'youtu.be';

    if (videoUrl.protocol !== 'https:' || !allowed) {
      return res.status(400).send('Invalid YouTube URL');
    }
  } catch {
    return res.status(400).send('Invalid URL');
  }

  const isAudio = format === 'mp3' || quality === 'audio';

  if (format !== 'mp3' && format !== 'mp4') {
    return res.status(400).send('Unsupported format');
  }

  const allowedQualities = ['360', '480', '720', '1080'];

  const selectedQuality = allowedQualities.includes(String(quality))
    ? String(quality)
    : '720';

  let tempDir;
  let yt;

  try {
    // Create unique temporary directory
    tempDir = await fs.promises.mkdtemp(
      path.join(os.tmpdir(), 'lumina-')
    );

    const cookieSource = '/etc/secrets/cookies.txt';
    const cookiePath = path.join(tempDir, 'cookies.txt');

    const args = [
      '--no-playlist',
      '--no-warnings',
      '--no-progress',
      '--no-part',
      '--no-cache-dir',

      // YouTube JavaScript challenge support
      '--js-runtimes', 'deno',
      '--remote-components', 'ejs:github',

      '-P', tempDir,
      '-o', '%(id)s.%(ext)s'
    ];

    // Copy Render Secret Cookie File
    if (fs.existsSync(cookieSource)) {
      await fs.promises.copyFile(cookieSource, cookiePath);

      args.push('--cookies', cookiePath);

      console.log('Cookie file loaded successfully');
    } else {
      console.log('Cookie file not found; using public access');
    }

    // Select video or audio format
    if (isAudio) {
      args.push(
        '-f', 'bestaudio/best',
        '--extract-audio',
        '--audio-format', 'mp3'
      );
    } else {
      args.push(
        '-f',
        `bv*[height<=${selectedQuality}][ext=mp4]+ba[ext=m4a]/b[height<=${selectedQuality}][ext=mp4]/b[height<=${selectedQuality}]`,
        '--merge-output-format', 'mp4'
      );
    }

    args.push('--', videoUrl.href);

    console.log('Starting Lumina download...');

    // Start yt-dlp
    yt = spawn('yt-dlp', args, {
      stdio: ['ignore', 'ignore', 'pipe']
    });

    let errorOutput = '';

    yt.stderr.on('data', (data) => {
      const message = data.toString();

      errorOutput += message;

      if (errorOutput.length > 12000) {
        errorOutput = errorOutput.slice(-12000);
      }

      console.error('yt-dlp:', message);
    });

    // Handle client disconnect
    res.on('close', () => {
      if (!res.writableEnded && yt && !yt.killed) {
        yt.kill('SIGTERM');
      }
    });

    // Wait for yt-dlp to finish
    const exitCode = await new Promise((resolve, reject) => {
      yt.on('error', reject);
      yt.on('close', resolve);
    });

    if (exitCode !== 0) {
      console.error('yt-dlp failed:', errorOutput);

      if (!res.headersSent && !res.destroyed) {
        res.status(500).send(
          'Download failed: ' +
          (errorOutput.slice(-2500) || 'Unknown error')
        );
      }

      return;
    }

    // Find downloaded file
    const files = await fs.promises.readdir(tempDir);

    const extensions = isAudio
      ? ['.mp3']
      : ['.mp4', '.webm', '.mkv', '.mov'];

    const outputFile = files
      .filter(file =>
        extensions.includes(path.extname(file).toLowerCase())
      )
      .map(file => path.join(tempDir, file))[0];

    if (!outputFile) {
      throw new Error('Downloaded file was not found');
    }

    const actualExt = path.extname(outputFile);

    const filename = `LuminaStock_${Date.now()}${actualExt}`;

    console.log('Download completed:', filename);

    // Send file to user
    await new Promise((resolve) => {
      res.download(outputFile, filename, (err) => {
        if (err) {
          console.error('File delivery error:', err);

          if (!res.headersSent && !res.destroyed) {
            res.status(500).send('File delivery failed');
          }
        }

        resolve();
      });
    });

  } catch (err) {
    console.error('Download server error:', err);

    if (!res.headersSent && !res.destroyed) {
      res.status(500).send(
        'Server error: ' + err.message
      );
    }

  } finally {
    // Clean temporary files
    if (yt && !yt.killed && yt.exitCode === null) {
      yt.kill('SIGTERM');
    }

    if (tempDir) {
      try {
        await fs.promises.rm(tempDir, {
          recursive: true,
          force: true
        });

        console.log('Temporary files cleaned successfully');

      } catch (cleanupError) {
        console.error('Cleanup error:', cleanupError);
      }
    }
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Lumina server running on port ${PORT}`);
});
