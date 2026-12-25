(function () {
    "use strict";

    function initReport() {
        jQuery("#vulnerabilities").hide();

        var spinner = document.getElementById("statusSpinner");
        var refreshLink = document.getElementById("refresh_status");
        var refreshAnchor = document.getElementById("refresh_status_link");
        var reportDiv = document.getElementById("reportContainer");
        var spinner1 = document.getElementById("resultsStatusSpinner");
        var resultContent = document.getElementById("resultContents");
        var chartWidgetsDiv = document.getElementById("charts-widgets");
        var dataEl = document.getElementById("qualys-was-report-data");

        if (refreshAnchor) {
            refreshAnchor.addEventListener("click", function (e) {
                e.preventDefault();
                window.location.reload();
            });
        }

        var scanResults;

        if (spinner) {
            spinner.style.display = "block";
        }
        getStatus();

        jQuery("td#vulns #vulnsCount-link").on("click", function () {
            jQuery(".left-pill-item.vulns").click();
            return false;
        });

        jQuery(".left-pill-item").on("click", function () {
            var selected = jQuery(this).hasClass("selected");
            if (!selected) {
                jQuery(".left-pill-item").removeClass("selected");
                window.scrollTo(0, 0);
                jQuery(".reports-main-content").hide();
                jQuery(this).addClass("selected");
                if (jQuery(this).hasClass("vulns")) {
                    jQuery("#vulnerabilities").show();
                }
                if (jQuery(this).hasClass("summary")) {
                    jQuery("#build-summary").show();
                }
            }
        });

        function showReport(results) {
            reportDiv.style.display = "block";
            chartWidgetsDiv.style.display = "block";
            spinner1.style.display = "none";
            resultContent.style.display = "block";
            document.getElementById("scanResultsStats").style.display = "block";
            document.getElementById("scanRef").style.display = "table-cell";
            document.getElementById("targetUrlTR").style.display = "table-cell";
            var valArr = ["resultsStatus", "nbRequests", "authStatus", "reference", "linksCrawled", "scanDuration", "vulns", "igs", "sensitiveContents", "targetUrl"];
            for (var i = 0; i < valArr.length; i++) {
                if (valArr[i] === "vulns") {
                    document.getElementById("vulnsCount").innerHTML = results[valArr[i]];
                    document.getElementById("vulnsCount-link").innerHTML = results[valArr[i]];
                } else {
                    document.getElementById(valArr[i]).innerHTML = results[valArr[i]];
                    if (valArr[i] === "authStatus" && results[valArr[i]] == "NONE") {
                        document.getElementById("authStatus").innerHTML = "Not Used";
                    }
                    if (valArr[i] === "targetUrl") {
                        document.getElementById(valArr[i]).setAttribute("href", results[valArr[i]]);
                    }
                }
            }
        }

        function getStatus() {
            if (spinner) {
                spinner.style.display = "none";
            }
            if (!dataEl) {
                return;
            }
            var statusJson = dataEl.getAttribute("data-status");
            if (!statusJson) {
                return;
            }
            var a = JSON.parse(statusJson);
            var statusVal = document.getElementById("status_value");

            statusVal.innerHTML = a.value;
            document.getElementById("reference").innerHTML = a.reference;
            document.getElementById("targetUrl").innerHTML = a.targetUrl;
            if (a.targetUrl) {
                document.getElementById("targetUrl").setAttribute("href", a.targetUrl);
            }
            document.getElementById("scanRef").style.display = "table-cell";
            document.getElementById("targetUrlTR").style.display = "table-cell";
            statusVal.classList.add(a.cssClass);
            if ("resultsStatus" in a) {
                var rsElement = document.getElementById("resultsStatusDiv");
                rsElement.innerHTML = "[ " + a.resultsStatus + " ]";
                rsElement.style.display = "block";
                rsElement.style.float = "left";
            }

            if (a.cssClass === "success") {
                refreshLink.style.display = "none";
                reportDiv.style.display = "block";
                chartWidgetsDiv.style.display = "block";
                var scanResultJson = dataEl.getAttribute("data-scan-result");
                scanResults = scanResultJson ? JSON.parse(scanResultJson) : {};
                showReport(scanResults);
                drawVulnsCharts(scanResults);
                showEvaluationSummary(scanResults);
                showVulnsTable(scanResults);
            } else {
                refreshLink.style.display = "block";
            }
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initReport);
    } else {
        initReport();
    }
})();
