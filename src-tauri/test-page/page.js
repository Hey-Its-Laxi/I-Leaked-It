// Browser checks for the I Leaked It test page.
// Runs on load, posts one JSON result to /result, then shows the done text.
// No third-party assets, no analytics, no logging, no clicks needed.
(function () {
  "use strict";

  var GATHER_TIMEOUT_MS = 5000;

  // Reads the scan token from the URL fragment, then removes the fragment so
  // it does not stay in the address bar or browser history.
  function readToken() {
    var hash = window.location.hash || "";
    var token = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    try {
      if (window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(
          null,
          "",
          window.location.pathname + window.location.search
        );
      }
    } catch (error) {
      // Clearing the fragment is best effort.
    }
    return token;
  }

  function getLanguages() {
    try {
      if (Array.isArray(navigator.languages) && navigator.languages.length > 0) {
        return Array.prototype.slice.call(navigator.languages);
      }
      if (typeof navigator.language === "string" && navigator.language) {
        return [navigator.language];
      }
    } catch (error) {
      // Fall through to null.
    }
    return null;
  }

  function getTimeZone() {
    try {
      if (typeof Intl !== "undefined" && Intl.DateTimeFormat) {
        var zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
        if (typeof zone === "string" && zone) {
          return zone;
        }
      }
    } catch (error) {
      // Fall through to null.
    }
    return null;
  }

  function getTimeZoneOffsetMinutes() {
    try {
      var offset = new Date().getTimezoneOffset();
      return typeof offset === "number" && isFinite(offset) ? offset : null;
    } catch (error) {
      return null;
    }
  }

  function getScreen() {
    try {
      if (!window.screen) {
        return null;
      }
      var width = Number(window.screen.width);
      var height = Number(window.screen.height);
      if (!isFinite(width) || !isFinite(height) || width <= 0 || height <= 0) {
        return null;
      }
      var pixelRatio = Number(window.devicePixelRatio);
      var colorDepth = Number(window.screen.colorDepth);
      return {
        width: width,
        height: height,
        pixelRatio: isFinite(pixelRatio) && pixelRatio > 0 ? pixelRatio : null,
        colorDepth: isFinite(colorDepth) && colorDepth > 0 ? colorDepth : null
      };
    } catch (error) {
      return null;
    }
  }

  function getThreads() {
    try {
      var threads = Number(navigator.hardwareConcurrency);
      if (isFinite(threads) && threads > 0) {
        return Math.floor(threads);
      }
    } catch (error) {
      // Fall through to null.
    }
    return null;
  }

  function getDeviceMemory() {
    try {
      // Only Chromium-based browsers expose deviceMemory.
      if (typeof navigator.deviceMemory === "number" && isFinite(navigator.deviceMemory)) {
        return navigator.deviceMemory;
      }
    } catch (error) {
      // Fall through to null.
    }
    return null;
  }

  function getTouchPoints() {
    try {
      if (typeof navigator.maxTouchPoints === "number" && isFinite(navigator.maxTouchPoints)) {
        return navigator.maxTouchPoints;
      }
    } catch (error) {
      // Fall through to null.
    }
    return null;
  }

  function getPrivacy() {
    var privacy = {
      doNotTrack: null,
      globalPrivacyControl: null,
      localStorage: null,
      indexedDb: null,
      pdfViewerEnabled: null
    };
    try {
      var dnt = navigator.doNotTrack;
      if (dnt === undefined || dnt === null) {
        dnt = window.doNotTrack;
      }
      if (dnt !== undefined && dnt !== null) {
        privacy.doNotTrack = String(dnt);
      }
    } catch (error) {
      // Leave as null.
    }
    try {
      if (typeof navigator.globalPrivacyControl === "boolean") {
        privacy.globalPrivacyControl = navigator.globalPrivacyControl;
      }
    } catch (error) {
      // Leave as null.
    }
    try {
      var probeKey = "__ileakedit_probe__";
      window.localStorage.setItem(probeKey, "1");
      window.localStorage.removeItem(probeKey);
      privacy.localStorage = true;
    } catch (error) {
      privacy.localStorage = false;
    }
    try {
      privacy.indexedDb =
        typeof window.indexedDB !== "undefined" && window.indexedDB !== null;
    } catch (error) {
      privacy.indexedDb = false;
    }
    try {
      if (typeof navigator.pdfViewerEnabled === "boolean") {
        privacy.pdfViewerEnabled = navigator.pdfViewerEnabled;
      }
    } catch (error) {
      // Leave as null.
    }
    return privacy;
  }

  function getNetworkHints() {
    try {
      var connection =
        navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      if (!connection) {
        return null;
      }
      var hints = {
        effectiveType: null,
        downlinkMbps: null,
        rttMs: null,
        saveData: null
      };
      if (typeof connection.effectiveType === "string" && connection.effectiveType) {
        hints.effectiveType = connection.effectiveType;
      }
      if (
        typeof connection.downlink === "number" &&
        isFinite(connection.downlink) &&
        connection.downlink >= 0
      ) {
        hints.downlinkMbps = connection.downlink;
      }
      if (
        typeof connection.rtt === "number" &&
        isFinite(connection.rtt) &&
        connection.rtt >= 0
      ) {
        hints.rttMs = connection.rtt;
      }
      if (typeof connection.saveData === "boolean") {
        hints.saveData = connection.saveData;
      }
      if (
        hints.effectiveType === null &&
        hints.downlinkMbps === null &&
        hints.rttMs === null &&
        hints.saveData === null
      ) {
        return null;
      }
      return hints;
    } catch (error) {
      return null;
    }
  }

  var FONT_CANDIDATES = [
    "Arial",
    "Arial Black",
    "Bahnschrift",
    "Calibri",
    "Cambria",
    "Candara",
    "Comic Sans MS",
    "Consolas",
    "Constantia",
    "Corbel",
    "Courier New",
    "Ebrima",
    "Franklin Gothic Medium",
    "Gabriola",
    "Georgia",
    "Impact",
    "Ink Free",
    "Lucida Console",
    "Lucida Sans Unicode",
    "Malgun Gothic",
    "Microsoft Sans Serif",
    "MS Gothic",
    "MV Boli",
    "Nirmala UI",
    "Palatino Linotype",
    "Segoe Print",
    "Segoe Script",
    "Segoe UI",
    "SimSun",
    "Sitka Text",
    "Sylfaen",
    "Symbol",
    "Tahoma",
    "Times New Roman",
    "Trebuchet MS",
    "Verdana",
    "Webdings",
    "Wingdings",
    "Helvetica",
    "Helvetica Neue",
    "Menlo",
    "Monaco",
    "DejaVu Sans",
    "Liberation Sans",
    "Ubuntu",
    "Noto Sans",
    "Cantarell"
  ];
  var FONT_BASE_FAMILIES = ["monospace", "sans-serif", "serif"];

  function measureTextWidth(text, fontFamily) {
    var span = document.createElement("span");
    span.textContent = text;
    span.style.position = "absolute";
    span.style.left = "-9999px";
    span.style.top = "-9999px";
    span.style.visibility = "hidden";
    span.style.whiteSpace = "nowrap";
    span.style.fontSize = "72px";
    span.style.fontFamily = fontFamily;
    var parent = document.body || document.documentElement;
    parent.appendChild(span);
    var width = span.offsetWidth;
    parent.removeChild(span);
    return width;
  }

  // Measures a fixed string with each candidate font against each base family.
  // A different width means the candidate font is installed.
  function getFonts() {
    var detected = [];
    try {
      var sample = "mmmmmmmmmmlli";
      var baselines = {};
      for (var b = 0; b < FONT_BASE_FAMILIES.length; b += 1) {
        baselines[FONT_BASE_FAMILIES[b]] = measureTextWidth(sample, FONT_BASE_FAMILIES[b]);
      }
      if (baselines[FONT_BASE_FAMILIES[0]] <= 0) {
        return detected;
      }
      for (var i = 0; i < FONT_CANDIDATES.length; i += 1) {
        var name = FONT_CANDIDATES[i];
        for (var j = 0; j < FONT_BASE_FAMILIES.length; j += 1) {
          var base = FONT_BASE_FAMILIES[j];
          var width = measureTextWidth(sample, '"' + name + '", ' + base);
          if (width > 0 && width !== baselines[base]) {
            detected.push(name);
            break;
          }
        }
      }
    } catch (error) {
      // Return whatever was detected so far.
    }
    return detected;
  }

  function stringOrNull(value) {
    return typeof value === "string" && value ? value : null;
  }

  function toHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i += 1) {
      out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    }
    return out;
  }

  // Renders a fixed scene and returns a short SHA-256 hash of the pixels.
  function canvasCheck() {
    return new Promise(function (resolve) {
      try {
        var canvas = document.createElement("canvas");
        canvas.width = 280;
        canvas.height = 60;
        var context = canvas.getContext("2d");
        if (!context) {
          resolve({ supported: false, hash: null });
          return;
        }
        context.fillStyle = "#f2f4f8";
        context.fillRect(0, 0, 280, 60);
        context.fillStyle = "#1b4f72";
        context.font = "18px sans-serif";
        context.fillText("I Leaked It canvas check \u2713", 8, 24);
        context.fillStyle = "rgba(200, 60, 40, 0.7)";
        context.beginPath();
        context.arc(220, 38, 14, 0, Math.PI * 2);
        context.fill();
        context.strokeStyle = "#2e86c1";
        context.lineWidth = 2;
        context.beginPath();
        context.moveTo(8, 44);
        context.lineTo(120, 52);
        context.stroke();

        var pixels = context.getImageData(0, 0, canvas.width, canvas.height).data;
        if (
          !window.crypto ||
          !window.crypto.subtle ||
          typeof window.crypto.subtle.digest !== "function"
        ) {
          resolve({ supported: true, hash: null });
          return;
        }
        window.crypto.subtle
          .digest("SHA-256", pixels.buffer)
          .then(function (digest) {
            resolve({ supported: true, hash: toHex(new Uint8Array(digest)).slice(0, 16) });
          })
          .catch(function () {
            resolve({ supported: true, hash: null });
          });
      } catch (error) {
        resolve({ supported: false, hash: null });
      }
    });
  }

  // Renders a fixed silent tone through an audio compressor and returns a
  // short SHA-256 hash of the samples. Small audio stack differences change it.
  function audioCheck() {
    return new Promise(function (resolve) {
      var finished = false;
      var timer = null;
      function finish(result) {
        if (finished) {
          return;
        }
        finished = true;
        if (timer !== null) {
          clearTimeout(timer);
        }
        resolve(result);
      }
      try {
        var OfflineContext =
          window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!OfflineContext) {
          finish({ supported: false, hash: null });
          return;
        }
        var context = new OfflineContext(1, 44100, 44100);
        var oscillator = context.createOscillator();
        oscillator.type = "triangle";
        oscillator.frequency.value = 10000;
        var compressor = context.createDynamicsCompressor();
        compressor.threshold.value = -50;
        compressor.knee.value = 40;
        compressor.ratio.value = 12;
        compressor.attack.value = 0;
        compressor.release.value = 0.25;
        oscillator.connect(compressor);
        compressor.connect(context.destination);
        oscillator.start(0);
        timer = setTimeout(function () {
          finish({ supported: false, hash: null });
        }, 3000);
        context.oncomplete = function (event) {
          try {
            var samples = event.renderedBuffer.getChannelData(0);
            if (
              !window.crypto ||
              !window.crypto.subtle ||
              typeof window.crypto.subtle.digest !== "function"
            ) {
              finish({ supported: true, hash: null });
              return;
            }
            var copy = new Float32Array(samples.length);
            copy.set(samples);
            window.crypto.subtle
              .digest("SHA-256", copy.buffer)
              .then(function (digest) {
                finish({
                  supported: true,
                  hash: toHex(new Uint8Array(digest)).slice(0, 16)
                });
              })
              .catch(function () {
                finish({ supported: true, hash: null });
              });
          } catch (error) {
            finish({ supported: true, hash: null });
          }
        };
        var rendering = context.startRendering();
        if (rendering && typeof rendering.catch === "function") {
          rendering.catch(function () {
            finish({ supported: false, hash: null });
          });
        }
      } catch (error) {
        finish({ supported: false, hash: null });
      }
    });
  }

  function webglCheck() {
    try {
      var canvas = document.createElement("canvas");
      var gl =
        canvas.getContext("webgl") ||
        canvas.getContext("experimental-webgl");
      if (!gl) {
        return null;
      }
      var vendor = null;
      var renderer = null;
      var debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
      if (debugInfo) {
        vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
        renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);
      }
      if (!vendor) {
        vendor = gl.getParameter(gl.VENDOR);
      }
      if (!renderer) {
        renderer = gl.getParameter(gl.RENDERER);
      }
      return {
        vendor: typeof vendor === "string" ? vendor : null,
        renderer: typeof renderer === "string" ? renderer : null
      };
    } catch (error) {
      return null;
    }
  }

  function cleanBrands(list) {
    var out = [];
    if (!Array.isArray(list)) {
      return out;
    }
    for (var i = 0; i < list.length; i += 1) {
      var item = list[i];
      if (!item || typeof item.brand !== "string" || !item.brand) {
        continue;
      }
      out.push({
        brand: item.brand,
        version: typeof item.version === "string" ? item.version : ""
      });
    }
    return out;
  }

  // Reads the low-entropy user agent client hints, then asks for the
  // high-entropy values (platform version, architecture, bitness, model).
  function userAgentDataCheck() {
    return new Promise(function (resolve) {
      try {
        var uad = navigator.userAgentData;
        if (!uad) {
          resolve(null);
          return;
        }
        var low = {
          brands: cleanBrands(uad.brands),
          mobile: typeof uad.mobile === "boolean" ? uad.mobile : null,
          platform: stringOrNull(uad.platform),
          platformVersion: null,
          architecture: null,
          bitness: null,
          model: null,
          fullVersionList: null
        };
        if (typeof uad.getHighEntropyValues !== "function") {
          resolve(low);
          return;
        }
        var finished = false;
        var timer = setTimeout(function () {
          if (!finished) {
            finished = true;
            resolve(low);
          }
        }, 2000);
        uad
          .getHighEntropyValues([
            "architecture",
            "bitness",
            "model",
            "platformVersion",
            "fullVersionList"
          ])
          .then(function (high) {
            if (finished) {
              return;
            }
            finished = true;
            clearTimeout(timer);
            if (!high) {
              resolve(low);
              return;
            }
            var highBrands = cleanBrands(high.brands);
            var fullVersions = cleanBrands(high.fullVersionList);
            resolve({
              brands: highBrands.length > 0 ? highBrands : low.brands,
              mobile: typeof high.mobile === "boolean" ? high.mobile : low.mobile,
              platform: stringOrNull(high.platform) || low.platform,
              platformVersion: stringOrNull(high.platformVersion),
              architecture: stringOrNull(high.architecture),
              bitness: stringOrNull(high.bitness),
              model: stringOrNull(high.model),
              fullVersionList: fullVersions.length > 0 ? fullVersions : null
            });
          })
          .catch(function () {
            if (!finished) {
              finished = true;
              clearTimeout(timer);
              resolve(low);
            }
          });
      } catch (error) {
        resolve(null);
      }
    });
  }

  // Asks WebGPU for an adapter and reads its vendor, architecture, device, and
  // description strings. Resolves null when WebGPU is not available at all.
  function webgpuCheck() {
    return new Promise(function (resolve) {
      var finished = false;
      var timer = null;
      function finish(result) {
        if (finished) {
          return;
        }
        finished = true;
        if (timer !== null) {
          clearTimeout(timer);
        }
        resolve(result);
      }
      try {
        if (!navigator.gpu || typeof navigator.gpu.requestAdapter !== "function") {
          resolve(null);
          return;
        }
        timer = setTimeout(function () {
          finish({ available: false });
        }, 2000);
        navigator.gpu
          .requestAdapter()
          .then(function (adapter) {
            if (!adapter) {
              finish({ available: false });
              return;
            }
            var detailsPromise;
            if (adapter.info) {
              detailsPromise = Promise.resolve(adapter.info);
            } else if (typeof adapter.requestAdapterInfo === "function") {
              detailsPromise = adapter.requestAdapterInfo();
            } else {
              detailsPromise = Promise.resolve(null);
            }
            detailsPromise
              .then(function (details) {
                finish({
                  available: true,
                  vendor: details ? stringOrNull(details.vendor) : null,
                  architecture: details ? stringOrNull(details.architecture) : null,
                  device: details ? stringOrNull(details.device) : null,
                  description: details ? stringOrNull(details.description) : null
                });
              })
              .catch(function () {
                finish({
                  available: true,
                  vendor: null,
                  architecture: null,
                  device: null,
                  description: null
                });
              });
          })
          .catch(function () {
            finish({ available: false });
          });
      } catch (error) {
        finish({ available: false });
      }
    });
  }

  // Extracts type, address, and protocol from an RTCIceCandidate.
  // Uses the standard fields when present and falls back to parsing the
  // candidate line: candidate:<foundation> <component> <transport> <priority>
  // <address> <port> typ <type> ...
  function parseCandidate(candidate) {
    var type = typeof candidate.type === "string" ? candidate.type : null;
    var address = typeof candidate.address === "string" ? candidate.address : null;
    var protocol =
      typeof candidate.protocol === "string" ? candidate.protocol.toLowerCase() : null;

    if (!type || !address || !protocol) {
      var text = typeof candidate.candidate === "string" ? candidate.candidate : "";
      var parts = text.replace(/^a=/, "").split(/\s+/);
      for (var i = 0; i < parts.length; i += 1) {
        if (parts[i] === "typ" && i + 1 < parts.length && !type) {
          type = parts[i + 1];
        }
      }
      if (parts.length >= 8) {
        if (!protocol) {
          protocol = parts[2].toLowerCase();
        }
        if (!address) {
          address = parts[4];
        }
      }
    }

    if (!address || !type) {
      return null;
    }
    return {
      type: type,
      address: address,
      protocol: protocol || null
    };
  }

  function gatherCandidates(stunUrl) {
    return new Promise(function (resolve) {
      var PeerConnection =
        window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (!PeerConnection) {
        resolve({ gathered: false, skipped: false, candidates: [] });
        return;
      }

      var pc = null;
      var finished = false;
      var candidates = [];
      var seen = {};
      var timer = null;

      function finish(completed) {
        if (finished) {
          return;
        }
        finished = true;
        if (timer !== null) {
          clearTimeout(timer);
        }
        if (pc) {
          try {
            pc.onicecandidate = null;
          } catch (error) {
            // Ignore cleanup errors.
          }
          try {
            pc.close();
          } catch (error) {
            // Ignore cleanup errors.
          }
        }
        resolve({
          gathered: completed || candidates.length > 0,
          skipped: false,
          candidates: candidates
        });
      }

      try {
        pc = new PeerConnection({ iceServers: [{ urls: stunUrl }] });
      } catch (error) {
        resolve({ gathered: false, skipped: false, candidates: [] });
        return;
      }

      pc.onicecandidate = function (event) {
        if (!event.candidate) {
          finish(true);
          return;
        }
        var parsed = parseCandidate(event.candidate);
        if (!parsed) {
          return;
        }
        var key = parsed.type + "|" + parsed.protocol + "|" + parsed.address;
        if (seen[key]) {
          return;
        }
        seen[key] = true;
        candidates.push(parsed);
      };

      timer = setTimeout(function () {
        finish(false);
      }, GATHER_TIMEOUT_MS);

      try {
        if (typeof pc.createDataChannel === "function") {
          pc.createDataChannel("probe");
        }
        pc.createOffer()
          .then(function (offer) {
            return pc.setLocalDescription(offer);
          })
          .catch(function () {
            finish(false);
          });
      } catch (error) {
        finish(false);
      }
    });
  }

  // Asks the backend for the configured STUN URL. A null URL means offline
  // mode is on, so WebRTC is skipped. With no STUN URL the page sends no
  // WebRTC traffic to any peer.
  function webrtcCheck() {
    return fetch("/config", { cache: "no-store" })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("config request failed");
        }
        return response.json();
      })
      .then(function (config) {
        var stunUrl = config && typeof config.stunUrl === "string" ? config.stunUrl : null;
        if (!stunUrl) {
          return { gathered: false, skipped: true, candidates: [] };
        }
        return gatherCandidates(stunUrl);
      })
      .catch(function () {
        return { gathered: false, skipped: false, candidates: [] };
      });
  }

  function postResult(token, result) {
    if (!token) {
      return Promise.resolve(false);
    }
    return fetch("/result", {
      method: "POST",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "X-Scan-Token": token
      },
      body: JSON.stringify(result)
    })
      .then(function (response) {
        return response.ok;
      })
      .catch(function () {
        return false;
      });
  }

  function showDone() {
    var status = document.getElementById("status");
    if (status) {
      status.textContent = "You can close this tab.";
    }
  }

  function run() {
    var token = readToken();
    var result = {
      userAgent: typeof navigator.userAgent === "string" ? navigator.userAgent : null,
      platform: typeof navigator.platform === "string" ? navigator.platform : null,
      languages: getLanguages(),
      timeZone: getTimeZone(),
      timeZoneOffsetMinutes: getTimeZoneOffsetMinutes(),
      screen: getScreen(),
      threads: getThreads(),
      deviceMemoryGb: getDeviceMemory(),
      touchPoints: getTouchPoints(),
      cookieEnabled:
        typeof navigator.cookieEnabled === "boolean" ? navigator.cookieEnabled : null,
      privacy: getPrivacy(),
      network: getNetworkHints(),
      fonts: getFonts(),
      canvas: null,
      webgl: webglCheck(),
      webrtc: null,
      userAgentData: null,
      audio: null,
      webgpu: null
    };

    return Promise.all([
      canvasCheck(),
      webrtcCheck(),
      audioCheck(),
      webgpuCheck(),
      userAgentDataCheck()
    ])
      .then(function (values) {
        result.canvas = values[0];
        result.webrtc = values[1];
        result.audio = values[2];
        result.webgpu = values[3];
        result.userAgentData = values[4];
        return postResult(token, result);
      })
      .catch(function () {
        // Partial failures still post what was gathered.
        return postResult(token, result);
      });
  }

  try {
    run().then(showDone, showDone);
  } catch (error) {
    showDone();
  }
})();
