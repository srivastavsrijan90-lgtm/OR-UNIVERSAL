/**
 * UniversalQR Shared Frontend Interactions (CSP-strict, modularized)
 * Zero inline event handlers; handles navigation menus, password toggles,
 * alerts, dashboard filtering, confirmations, sharing, dynamic fields,
 * and WebRTC camera capture.
 */

(function () {
    "use strict";

    let videoStream = null;

    function stopCamera() {
        if (!videoStream) return;
        videoStream.getTracks().forEach(function (track) {
            track.stop();
        });
        videoStream = null;
    }

    async function startCamera() {
        const video = document.getElementById("cameraStream");
        const statusText = document.getElementById("cameraStatusText");
        if (!video || !statusText) return;

        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            statusText.textContent = "Camera API is unavailable in this browser. Please use File Upload instead.";
            return;
        }
        try {
            const stream = await navigator.mediaDevices.getUserMedia({
                video: { facingMode: "environment" },
            });
            videoStream = stream;
            video.srcObject = stream;
            statusText.textContent = 'Camera is active. Position entity and click "Take Snapshot".';
        } catch (err) {
            statusText.textContent = "Camera access error: " + err.message + ". Please use File Upload instead.";
        }
    }

    function switchPhotoTab(tab) {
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
            startCamera();
        } else {
            stopCamera();
        }
    }

    function snapCameraPhoto() {
        const video = document.getElementById("cameraStream");
        const canvas = document.getElementById("cameraCanvas");
        const preview = document.getElementById("capturedPreview");
        const hiddenData = document.getElementById("cameraPhotoData");
        const retakeBtn = document.getElementById("retakePhotoBtn");
        const snapBtn = document.getElementById("snapPhotoBtn");
        const statusText = document.getElementById("cameraStatusText");

        if (!video || !video.videoWidth || !canvas || !hiddenData) return;

        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext("2d");
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

        const dataUrl = canvas.toDataURL("image/png");
        hiddenData.value = dataUrl;
        if (preview) {
            preview.src = dataUrl;
            preview.style.display = "block";
        }
        video.style.display = "none";
        if (snapBtn) snapBtn.style.display = "none";
        if (retakeBtn) retakeBtn.style.display = "inline-block";
        if (statusText) statusText.textContent = "Snapshot captured successfully!";
        stopCamera();
    }

    function retakeCameraPhoto() {
        const video = document.getElementById("cameraStream");
        const preview = document.getElementById("capturedPreview");
        const hiddenData = document.getElementById("cameraPhotoData");
        const retakeBtn = document.getElementById("retakePhotoBtn");
        const snapBtn = document.getElementById("snapPhotoBtn");

        if (hiddenData) hiddenData.value = "";
        if (preview) preview.style.display = "none";
        if (video) video.style.display = "block";
        if (snapBtn) snapBtn.style.display = "inline-block";
        if (retakeBtn) retakeBtn.style.display = "none";
        startCamera();
    }

    function addCustomField(name, value) {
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
    }

    function initUserDropdown() {
        const userMenuBtn = document.getElementById("userMenuBtn");
        const userDropdownPanel = document.getElementById("userDropdownPanel");
        if (!userMenuBtn || !userDropdownPanel) return;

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

    function initMobileMenu() {
        const mobileToggle = document.getElementById("mobileMenuToggle");
        const navLinks = document.getElementById("navLinks");
        if (!mobileToggle || !navLinks) return;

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

    function initFlashAlerts() {
        document.querySelectorAll(".alert-close").forEach(function (btn) {
            btn.addEventListener("click", function () {
                if (btn.parentElement) btn.parentElement.remove();
            });
        });
        window.setTimeout(function () {
            document.querySelectorAll(".alert[data-autohide='true']").forEach(function (alert) {
                alert.style.opacity = "0";
                window.setTimeout(function () {
                    alert.remove();
                }, 400);
            });
        }, 6000);
    }

    function initPasswordToggles() {
        document.querySelectorAll("[data-toggle-password]").forEach(function (btn) {
            btn.addEventListener("click", function () {
                const input = document.getElementById(btn.getAttribute("data-toggle-password"));
                if (!input) return;
                const showing = input.type === "password";
                input.type = showing ? "text" : "password";
                btn.textContent = showing ? "Hide" : "Show";
                btn.setAttribute("aria-pressed", String(showing));
                btn.setAttribute("aria-label", showing ? "Hide password" : "Show password");
            });
        });
    }

    function initSignupValidation() {
        const signupForm = document.getElementById("signupForm");
        if (!signupForm) return;
        signupForm.addEventListener("submit", function (e) {
            const p1 = document.getElementById("password");
            const p2 = document.getElementById("confirm_password");
            const hint = document.getElementById("passwordMatchHint");
            if (p1 && p2 && hint && p1.value !== p2.value) {
                e.preventDefault();
                hint.style.display = "block";
                p2.setAttribute("aria-invalid", "true");
                p2.focus();
            } else if (hint && p2) {
                hint.style.display = "none";
                p2.removeAttribute("aria-invalid");
            }
        });
    }

    function initCopyUserId() {
        const copyBtn = document.getElementById("copyUserIdBtn");
        if (!copyBtn) return;
        copyBtn.addEventListener("click", function () {
            const code = copyBtn.getAttribute("data-user-code") || "";
            const label = document.getElementById("copyUserIdLabel");
            const status = document.getElementById("copyStatus");
            const onSuccess = function () {
                if (label) label.textContent = "Copied: " + code;
                if (status) status.textContent = "User ID " + code + " copied to clipboard.";
                window.setTimeout(function () {
                    if (label) label.textContent = "ID: " + code;
                }, 2000);
            };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(code).then(onSuccess).catch(function () {
                    window.prompt("Copy your User ID:", code);
                });
            } else {
                window.prompt("Copy your User ID:", code);
            }
        });
    }

    function initDashboardFilters() {
        const searchInput = document.getElementById("profileSearchInput");
        const chips = document.querySelectorAll("[data-category-filter]");
        if (!searchInput && !chips.length) return;

        let activeCategory = "all";
        const filterProfiles = function () {
            const query = searchInput ? searchInput.value.toLowerCase().trim() : "";
            const cards = document.querySelectorAll(".profile-card");
            let visibleCount = 0;
            cards.forEach(function (card) {
                const name = card.getAttribute("data-name") || "";
                const category = (card.getAttribute("data-category") || "").toLowerCase();
                const matchesQuery = !query || name.includes(query) || category.includes(query);
                const matchesCat = activeCategory === "all" || category.includes(activeCategory);
                const visible = matchesQuery && matchesCat;
                card.style.display = visible ? "flex" : "none";
                if (visible) visibleCount += 1;
            });
            const status = document.getElementById("filterStatus");
            if (status) {
                status.textContent = visibleCount + " profile" + (visibleCount === 1 ? "" : "s") + " shown.";
            }
        };

        if (searchInput) searchInput.addEventListener("input", filterProfiles);
        chips.forEach(function (chip) {
            chip.addEventListener("click", function () {
                activeCategory = (chip.getAttribute("data-category-filter") || "all").toLowerCase();
                document.querySelectorAll(".filter-chip").forEach(function (c) {
                    c.classList.remove("active");
                    c.setAttribute("aria-pressed", "false");
                });
                chip.classList.add("active");
                chip.setAttribute("aria-pressed", "true");
                filterProfiles();
            });
        });
    }

    function initConfirmForms() {
        document.querySelectorAll("form[data-confirm-delete]").forEach(function (form) {
            form.addEventListener("submit", function (e) {
                const entityName = form.getAttribute("data-confirm-delete") || "this item";
                const msg = 'Are you sure you want to delete profile "' + entityName + '"? This action cannot be undone.';
                if (!window.confirm(msg)) {
                    e.preventDefault();
                }
            });
        });
        document.querySelectorAll("form[data-confirm-message]").forEach(function (form) {
            form.addEventListener("submit", function (e) {
                const msg = form.getAttribute("data-confirm-message") || "Are you sure?";
                if (!window.confirm(msg)) {
                    e.preventDefault();
                }
            });
        });
    }

    function initDoubleSubmitGuard() {
        document.querySelectorAll("form").forEach(function (form) {
            form.addEventListener("submit", function (e) {
                if (e.defaultPrevented) return;
                if (form.dataset.submitting === "1") {
                    e.preventDefault();
                    return;
                }
                form.dataset.submitting = "1";
                const submitBtn = form.querySelector("button[type='submit']");
                if (submitBtn) submitBtn.setAttribute("aria-busy", "true");
                window.setTimeout(function () {
                    delete form.dataset.submitting;
                    if (submitBtn) submitBtn.removeAttribute("aria-busy");
                }, 4000);
            });
        });
    }

    function initProfileActions() {
        const printBtn = document.getElementById("printProfileBtn");
        if (printBtn) {
            printBtn.addEventListener("click", function () {
                window.print();
            });
        }
        const shareBtn = document.getElementById("shareProfileBtn");
        if (!shareBtn) return;

        shareBtn.addEventListener("click", function () {
            const url = shareBtn.getAttribute("data-share-url") || window.location.href;
            const title = shareBtn.getAttribute("data-share-title") || document.title;
            const text = shareBtn.getAttribute("data-share-text") || "";
            const status = document.getElementById("shareStatus");
            if (navigator.share) {
                navigator.share({ title: title, text: text, url: url }).catch(function () {});
            } else if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(url).then(function () {
                    if (status) status.textContent = "Profile link copied to clipboard.";
                }).catch(function () {
                    window.prompt("Copy Profile URL:", url);
                });
            } else {
                window.prompt("Copy Profile URL:", url);
            }
        });
    }

    function initPhotoCapture() {
        const tabUploadBtn = document.getElementById("tabUploadBtn");
        const tabCameraBtn = document.getElementById("tabCameraBtn");
        const snapBtn = document.getElementById("snapPhotoBtn");
        const retakeBtn = document.getElementById("retakePhotoBtn");

        if (tabUploadBtn) tabUploadBtn.addEventListener("click", function () { switchPhotoTab("upload"); });
        if (tabCameraBtn) tabCameraBtn.addEventListener("click", function () { switchPhotoTab("camera"); });
        if (snapBtn) snapBtn.addEventListener("click", snapCameraPhoto);
        if (retakeBtn) retakeBtn.addEventListener("click", retakeCameraPhoto);
    }

    function initCustomFields() {
        const addFieldBtn = document.getElementById("addCustomFieldBtn");
        const fieldsContainer = document.getElementById("customFieldsContainer");
        if (addFieldBtn) {
            addFieldBtn.addEventListener("click", function () {
                addCustomField();
            });
        }
        if (!fieldsContainer) return;

        const initialJson = fieldsContainer.getAttribute("data-initial-fields");
        if (initialJson) {
            try {
                const parsed = JSON.parse(initialJson);
                if (Array.isArray(parsed) && parsed.length > 0) {
                    parsed.forEach(function (field) {
                        addCustomField(field.name || "", field.value || "");
                    });
                    return;
                }
            } catch (err) {
                // Fall back to empty row
            }
            addCustomField();
        } else if (fieldsContainer.getAttribute("data-default-field") === "1") {
            addCustomField("Primary Contact / Owner", "");
        }
    }

    document.addEventListener("DOMContentLoaded", function () {
        initUserDropdown();
        initMobileMenu();
        initFlashAlerts();
        initPasswordToggles();
        initSignupValidation();
        initCopyUserId();
        initDashboardFilters();
        initConfirmForms();
        initDoubleSubmitGuard();
        initProfileActions();
        initPhotoCapture();
        initCustomFields();
    });

    window.addEventListener("beforeunload", stopCamera);
})();
