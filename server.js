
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

  // Only allow YouTube URLs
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

  // Create a unique writable folder for every request
  let tempDir;

  try {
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
      '-P', tempDir,
      '-o', '%(id)s.%(ext)s'
    ];

    // Copy Render Secret File to a writable location
    if (fs.existsSync(cookieSource)) {
      await fs.promises.copyFile(cookieSource, cookiePath);

      args.push('--cookies', cookiePath);

      console.log('Temporary cookie file created');
    } else {
      console.log('No cookie file found; using public access');
    }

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

    console.log('Starting yt-dlp download');

    const yt = spawn('yt-dlp', args, {
      stdio: ['ignore', 'ignore', 'pipe']
    });

    let errorOutput = '';

    yt.stderr.on('data', (data) => {
      errorOutput += data.toString();

      // Keep only the latest error information
      if (errorOutput.length > 12000) {
        errorOutput = errorOutput.slice(-12000);
      }

      console.error(data.toString());
    });

    // Stop processing if the client disconnects
    res.on('close', () => {
      if (!res.writableEnded && !yt.killed) {
        yt.kill('SIGTERM');
      }
    });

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

    // Find the completed output file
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

    const filename =
      `LuminaStock_${Date.now()}${actualExt}`;

    console.log('Download completed:', filename);

    // Send completed file to the user
    await new Promise((resolve) => {
      res.download(outputFile, filename, (err) => {
        if (err) {
          console.error('Response download error:', err);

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
    // Clean up temporary files after delivery
    if (tempDir) {
      try {
        await fs.promises.rm(tempDir, {
          recursive: true,
          force: true
        });

        console.log('Temporary files cleaned');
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
