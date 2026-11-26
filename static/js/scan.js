/**
 * UniversalQR Scanner Controller
 * CSP-strict, anti-open-redirect, anti-phishing, race-condition safe.
 */

(function () {
    "use strict";

    let html5QrCode = null;
    let isScanning = false;
    let isStarting = false;
    let desiredMode = "camera";

    const PROFILE_PATH_RE = /^\/profile\/([A-Za-z0-9_-]{1,64})$/;
    const SAFE_SIG_RE = /^[0-9a-f]{32}$/;

    function showStatusMessage(elem, text, colorVar) {
        if (!elem) return;
        elem.style.color = colorVar || "var(--slate-600)";
        elem.textContent = text;
    }

    function buildSafeInternalUrl(pathname, searchStr) {
        const match = PROFILE_PATH_RE.exec(pathname);
        if (!match) return null;
        const safePath = "/profile/" + encodeURIComponent(match[1]);
        if (!searchStr) return safePath;
        const params = new URLSearchParams(searchStr);
        const sig = params.get("sig") || "";
        const ver = params.get("v") || "";
        if (SAFE_SIG_RE.test(sig) && /^\d{1,6}$/.test(ver)) {
            return safePath + "?v=" + encodeURIComponent(ver) + "&sig=" + encodeURIComponent(sig);
        }
        return safePath;
    }

    function stopLiveScanner() {
        if (!html5QrCode || !isScanning) return;
        const instance = html5QrCode;
        isScanning = false;
        instance.stop().catch(function () {});
    }

    function onScanSuccess(decodedText) {
        const trimmed = String(decodedText || "").trim();
        const statusElem = document.getElementById("scannerStatusText");

        stopLiveScanner();

        if (trimmed.startsWith("/profile/")) {
            try {
                const parsedLocal = new URL(trimmed, window.location.origin);
                const safeInternal = buildSafeInternalUrl(parsedLocal.pathname, parsedLocal.search);
                if (safeInternal) {
                    showStatusMessage(statusElem, "QR Code Detected! Redirecting to profile...", "var(--success-dark)");
                    window.location.href = safeInternal;
                    return;
                }
            } catch (e) {
                // Fall through to validation failure
            }
        }

        if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
            try {
                const parsed = new URL(trimmed);
                if (parsed.origin === window.location.origin) {
                    const safeInternal = buildSafeInternalUrl(parsed.pathname, parsed.search);
                    if (safeInternal) {
                        showStatusMessage(statusElem, "QR Code Detected! Redirecting to profile...", "var(--success-dark)");
                        window.location.href = safeInternal;
                        return;
                    }
                }
                if (parsed.protocol === "http:" || parsed.protocol === "https:") {
                    const extBox = document.getElementById("decodedExternalBox");
                    const extUrl = document.getElementById("decodedExternalUrl");
                    const extAnchor = document.getElementById("decodedExternalAnchor");
                    if (extBox && extUrl && extAnchor) {
                        extUrl.textContent = parsed.href;
                        extAnchor.href = parsed.href;
                        extBox.hidden = false;
                    }
                    showStatusMessage(
                        statusElem,
                        "External QR URL detected. Verify the destination domain carefully before opening.",
                        "var(--primary)"
                    );
                    return;
                }
            } catch (e) {
                // Fall through to UUID check
            }
        }

        if (/^[A-Za-z0-9_-]{1,64}$/.test(trimmed)) {
            showStatusMessage(statusElem, "QR Code Detected! Opening profile...", "var(--success-dark)");
            window.location.href = "/profile/" + encodeURIComponent(trimmed);
            return;
        }

        showStatusMessage(statusElem, "Unrecognized or unsafe QR payload.", "var(--danger-dark)");
    }

    function onScanFailure() {
        // Expected continuous frame misses while aligning QR
    }

    function buildScannerOptions() {
        const opts = {
            verbose: false,
            experimentalFeatures: { useBarCodeDetectorIfSupported: true },
        };
        if (typeof Html5QrcodeSupportedFormats !== "undefined") {
            opts.formatsToSupport = [Html5QrcodeSupportedFormats.QR_CODE];
        }
        return opts;
    }

    function startLiveScanner() {
        if (!document.getElementById("qrReader") || typeof Html5Qrcode === "undefined") return;
        if (isScanning || isStarting) return;

        isStarting = true;
        html5QrCode = new Html5Qrcode("qrReader", buildScannerOptions());
        const qrBoxCalc = function (viewfinderWidth, viewfinderHeight) {
            const minEdge = Math.min(viewfinderWidth, viewfinderHeight);
            const size = Math.max(180, Math.min(280, Math.floor(minEdge * 0.72)));
            return { width: size, height: size };
        };

        html5QrCode.start(
            { facingMode: "environment" },
            { fps: 15, qrbox: qrBoxCalc, aspectRatio: 1.0 },
            onScanSuccess,
            onScanFailure
        ).then(function () {
            isStarting = false;
            isScanning = true;
            if (desiredMode !== "camera") {
                stopLiveScanner();
                return;
            }
            showStatusMessage(
                document.getElementById("scannerStatusText"),
                "Camera active. Align QR code within the frame.",
                "var(--slate-600)"
            );
        }).catch(function (err) {
            isStarting = false;
            showStatusMessage(
                document.getElementById("scannerStatusText"),
                "Camera access error: " + String(err) + ". Try uploading a QR image instead.",
                "var(--danger-dark)"
            );
        });
    }

    function setScanMode(mode) {
        const camTab = document.getElementById("scanCameraTab");
        const fileTab = document.getElementById("scanFileTab");
        const camSec = document.getElementById("cameraScanSection");
        const fileSec = document.getElementById("fileScanSection");
        if (!camTab || !fileTab || !camSec || !fileSec) return;

        desiredMode = mode;
        const isCam = mode === "camera";
        camTab.classList.toggle("active", isCam);
        fileTab.classList.toggle("active", !isCam);
        camTab.setAttribute("aria-selected", String(isCam));
        fileTab.setAttribute("aria-selected", String(!isCam));

        camSec.hidden = !isCam;
        camSec.style.display = isCam ? "block" : "none";
        fileSec.hidden = isCam;
        fileSec.style.display = isCam ? "none" : "block";

        if (isCam) {
            startLiveScanner();
        } else {
            stopLiveScanner();
        }
    }

    document.addEventListener("DOMContentLoaded", function () {
        const camTab = document.getElementById("scanCameraTab");
        const fileTab = document.getElementById("scanFileTab");
        const fileInput = document.getElementById("qrFileInput");
        const manualForm = document.getElementById("manualLookupForm");

        if (camTab) camTab.addEventListener("click", function () { setScanMode("camera"); });
        if (fileTab) fileTab.addEventListener("click", function () { setScanMode("file"); });

        if (fileInput) {
            fileInput.addEventListener("change", function (e) {
                const file = e.target.files[0];
                if (!file || typeof Html5Qrcode === "undefined") return;
                const resultElem = document.getElementById("fileScanResult");
                showStatusMessage(resultElem, "Analyzing QR image...", "var(--slate-600)");

                const fileQrScanner = new Html5Qrcode("qrReader", buildScannerOptions());
                fileQrScanner.scanFile(file, false)
                    .then(function (decodedText) {
                        showStatusMessage(resultElem, "QR Code found: " + decodedText, "var(--success-dark)");
                        window.setTimeout(function () {
                            onScanSuccess(decodedText);
                        }, 100);
                    })
                    .catch(function (err) {
                        showStatusMessage(
                            resultElem,
                            "Could not find a valid QR code in this image: " + String(err),
                            "var(--danger-dark)"
                        );
                    });
            });
        }

        if (manualForm) {
            manualForm.addEventListener("submit", function (e) {
                e.preventDefault();
                const idInput = document.getElementById("manualProfileId");
                const id = idInput ? idInput.value.trim() : "";
                if (id && /^[A-Za-z0-9_-]{1,64}$/.test(id)) {
                    window.location.href = "/profile/" + encodeURIComponent(id);
                } else if (idInput) {
                    idInput.setCustomValidity("Please enter a valid profile ID (letters, numbers, '-' or '_').");
                    idInput.reportValidity();
                    idInput.setCustomValidity("");
                }
            });
        }

        startLiveScanner();
    });

    window.addEventListener("beforeunload", stopLiveScanner);
})();
