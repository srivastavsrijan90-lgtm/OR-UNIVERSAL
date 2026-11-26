/**
 * UniversalQR Shared Frontend Interactions
 * Handles accessible navigation menus, password toggles, alerts,
 * dynamic custom fields, and WebRTC camera photo capture.
 */

(function () {
    "use strict";

    // Dropdown user menu & mobile navigation
    document.addEventListener("DOMContentLoaded", function () {
        const userMenuBtn = document.getElementById("userMenuBtn");
        const userDropdownPanel = document.getElementById("userDropdownPanel");

        if (userMenuBtn && userDropdownPanel) {
            const closeUserMenu = function () {
                userDropdownPanel.classList.remove("show");
                userMenuBtn.setAttribute("aria-expanded", "false");
            };

            userMenuBtn.addEventListener("click", function (e) {
                e.stopPropagation();
                const isOpen = userDropdownPanel.classList.toggle("show");
                userMenuBtn.setAttribute("aria-expanded", String(isOpen));
            });

            document.addEventListener("click", function (e) {
                if (!userDropdownPanel.contains(e.target) && e.target !== userMenuBtn) {
                    closeUserMenu();
                }
            });

            document.addEventListener("keydown", function (e) {
                if (e.key === "Escape" && userDropdownPanel.classList.contains("show")) {
                    closeUserMenu();
                    userMenuBtn.focus();
                }
            });
        }

        const mobileToggle = document.getElementById("mobileMenuToggle");
        const navLinks = document.getElementById("navLinks");
        if (mobileToggle && navLinks) {
            mobileToggle.addEventListener("click", function () {
                const isOpen = navLinks.classList.toggle("nav-open");
                mobileToggle.classList.toggle("active", isOpen);
                mobileToggle.setAttribute("aria-expanded", String(isOpen));
            });

            document.addEventListener("keydown", function (e) {
                if (e.key === "Escape" && navLinks.classList.contains("nav-open")) {
                    navLinks.classList.remove("nav-open");
                    mobileToggle.classList.remove("active");
                    mobileToggle.setAttribute("aria-expanded", "false");
                    mobileToggle.focus();
                }
            });
        }

        // Auto-dismiss informational/success alerts after 6 seconds
        window.setTimeout(function () {
            document.querySelectorAll(".alert[data-autohide='true']").forEach(function (alert) {
                alert.style.opacity = "0";
                window.setTimeout(function () {
                    alert.remove();
                }, 400);
            });
        }, 6000);
    });

    // Accessible password visibility toggle
    window.togglePasswordVisibility = function (inputId, btn) {
        const input = document.getElementById(inputId);
        if (!input || !btn) return;
        const showing = input.type === "password";
        input.type = showing ? "text" : "password";
        btn.textContent = showing ? "Hide" : "Show";
        btn.setAttribute("aria-pressed", String(showing));
        btn.setAttribute("aria-label", showing ? "Hide password" : "Show password");
    };

    // Dynamic custom fields editor (Create & Edit Profile)
    window.addCustomField = function (name, value) {
        const fieldsContainer = document.getElementById("customFieldsContainer");
        if (!fieldsContainer) return;

        const row = document.createElement("div");
        row.className = "custom-field-row";

        const nameInput = document.createElement("input");
        nameInput.type = "text";
        nameInput.name = "field_name[]";
        nameInput.placeholder = "Field Label (e.g. Emergency Contact)";
        nameInput.setAttribute("aria-label", "Custom field label");
        nameInput.maxLength = 100;
        nameInput.value = name || "";
        nameInput.required = true;

        const valueInput = document.createElement("input");
        valueInput.type = "text";
        valueInput.name = "field_value[]";
        valueInput.placeholder = "Value (e.g. +91 9876543210)";
        valueInput.setAttribute("aria-label", "Custom field value");
        valueInput.maxLength = 1000;
        valueInput.value = value || "";
        valueInput.required = true;

        const removeBtn = document.createElement("button");
        removeBtn.type = "button";
        removeBtn.className = "btn-remove-row";
        removeBtn.textContent = "\u00d7";
        removeBtn.setAttribute("aria-label", "Remove custom field");
        removeBtn.addEventListener("click", function () {
            row.remove();
        });

        row.appendChild(nameInput);
        row.appendChild(valueInput);
        row.appendChild(removeBtn);
        fieldsContainer.appendChild(row);
    };

    // WebRTC Camera & File Upload Photo Switcher
    let videoStream = null;

    window.stopCamera = function () {
        if (videoStream) {
            videoStream.getTracks().forEach(function (track) {
                track.stop();
            });
            videoStream = null;
        }
    };

    window.startCamera = async function () {
        const video = document.getElementById("cameraStream");
        const statusText = document.getElementById("cameraStatusText");
        if (!video || !statusText) return;

        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            statusText.textContent = "Camera API is unavailable in this browser. Please use File Upload instead.";
            return;
        }
        try {
            videoStream = await navigator.mediaDevices.getUserMedia({
                video: { facingMode: "environment" },
            });
            video.srcObject = videoStream;
            statusText.textContent = 'Camera is active. Position entity and click "Take Snapshot".';
        } catch (err) {
            statusText.textContent = "Camera access error: " + err.message + ". Please use File Upload instead.";
        }
    };

    window.switchPhotoTab = function (tab) {
        const tabUpload = document.getElementById("tabUploadBtn");
        const tabCamera = document.getElementById("tabCameraBtn");
        const uploadPane = document.getElementById("uploadPane");
        const cameraPane = document.getElementById("cameraPane");
        if (!tabUpload || !tabCamera || !uploadPane || !cameraPane) return;

        const isCamera = tab === "camera";
        tabUpload.classList.toggle("active", !isCamera);
        tabCamera.classList.toggle("active", isCamera);
        tabUpload.setAttribute("aria-selected", String(!isCamera));
        tabCamera.setAttribute("aria-selected", String(isCamera));

        uploadPane.hidden = isCamera;
        uploadPane.style.display = isCamera ? "none" : "block";
        cameraPane.hidden = !isCamera;
        cameraPane.classList.toggle("active", isCamera);

        if (isCamera) {
            window.startCamera();
        } else {
            window.stopCamera();
        }
    };

    window.snapCameraPhoto = function () {
        const video = document.getElementById("cameraStream");
        const canvas = document.getElementById("cameraCanvas");
        const preview = document.getElementById("capturedPreview");
        const hiddenData = document.getElementById("cameraPhotoData");
        const retakeBtn = document.getElementById("retakePhotoBtn");
        const snapBtn = document.getElementById("snapPhotoBtn");
        const statusText = document.getElementById("cameraStatusText");

        if (!video || !video.videoWidth || !canvas) return;

        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext("2d");
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

        const dataUrl = canvas.toDataURL("image/png");
        hiddenData.value = dataUrl;
        preview.src = dataUrl;
        preview.style.display = "block";
        video.style.display = "none";
        snapBtn.style.display = "none";
        retakeBtn.style.display = "inline-block";
        statusText.textContent = "Snapshot captured successfully!";
        window.stopCamera();
    };

    window.retakeCameraPhoto = function () {
        const video = document.getElementById("cameraStream");
        const preview = document.getElementById("capturedPreview");
        const hiddenData = document.getElementById("cameraPhotoData");
        const retakeBtn = document.getElementById("retakePhotoBtn");
        const snapBtn = document.getElementById("snapPhotoBtn");

        hiddenData.value = "";
        preview.style.display = "none";
        video.style.display = "block";
        snapBtn.style.display = "inline-block";
        retakeBtn.style.display = "none";
        window.startCamera();
    };

    window.addEventListener("beforeunload", window.stopCamera);
})();
