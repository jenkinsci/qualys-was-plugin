(function () {
    "use strict";

    function findField(scope, name, id) {
        if (id) {
            var byId = scope.querySelector("#" + id);
            if (byId) {
                return byId;
            }
        }
        var byName = scope.querySelector('[name="' + name + '"]');
        if (byName) {
            return byName;
        }
        var byPrefixedName = scope.querySelector('[name="_.' + name + '"]');
        if (byPrefixedName) {
            return byPrefixedName;
        }
        return document.getElementById(id) || document.getElementsByName(name)[0] || document.getElementsByName("_." + name)[0] || null;
    }

    function findRow(scope, fieldName) {
        var el = findField(scope, fieldName, null);
        if (!el) {
            return null;
        }
        return el.closest(".jenkins-form-item, tr") || (el.parentNode ? el.parentNode.parentNode : null);
    }

    function initBuildStep(marker) {
        var scope = marker.closest("[descriptorid], form, .hetero-list-container > div") || document;

        function optionPlatformOnChange() {
            var apiServerRow = findRow(scope, "apiServer");
            var platformEl = findField(scope, "platform", "platform");
            if (!apiServerRow || !platformEl) {
                return;
            }
            apiServerRow.style.display = platformEl.value === "PCP" ? "table-row" : "none";
        }

        function optionAuthOnChange() {
            var authRecordEl = findField(scope, "authRecord", "authRecord");
            if (!authRecordEl) {
                return;
            }
            var otherAuthRow = findRow(scope, "authRecordId");
            var authRecordIdDiv = scope.querySelector("#authRecordIdDiv") || document.getElementById("authRecordIdDiv");
            if (authRecordEl.value === "other") {
                if (authRecordIdDiv) {
                    authRecordIdDiv.style.display = "block";
                }
                if (otherAuthRow) {
                    otherAuthRow.style.display = "table-row";
                }
            } else {
                if (otherAuthRow) {
                    otherAuthRow.style.display = "none";
                }
                if (authRecordIdDiv) {
                    authRecordIdDiv.style.display = "none";
                }
            }
        }

        function optionProfileOnChange() {
            var optionProfileEl = findField(scope, "optionProfile", "optionProfile");
            var otherOptionRow = findRow(scope, "optionProfileId");
            var profileNameDiv = scope.querySelector("#profileNameDiv") || document.getElementById("profileNameDiv");
            if (!optionProfileEl) {
                return;
            }
            if (optionProfileEl.value === "other") {
                if (profileNameDiv) {
                    profileNameDiv.style.display = "block";
                }
                if (otherOptionRow) {
                    otherOptionRow.style.display = "table-row";
                }
            } else {
                if (otherOptionRow) {
                    otherOptionRow.style.display = "none";
                }
                if (profileNameDiv) {
                    profileNameDiv.style.display = "none";
                }
            }
        }

        function optionHoursOnChange() {
            var cancelOptionsEl = findField(scope, "cancelOptions", "cancelOptions");
            var xHrsRow = findRow(scope, "cancelHours");
            var hoursDiv = scope.querySelector("#hoursDiv") || document.getElementById("hoursDiv");
            if (!cancelOptionsEl) {
                return;
            }
            if (cancelOptionsEl.value === "xhours") {
                if (hoursDiv) {
                    hoursDiv.style.display = "block";
                }
                if (xHrsRow) {
                    xHrsRow.style.display = "table-row";
                }
            } else {
                if (xHrsRow) {
                    xHrsRow.style.display = "none";
                }
                if (hoursDiv) {
                    hoursDiv.style.display = "none";
                }
            }
        }

        var otherAuthRow = findRow(scope, "authRecordId");
        var otherOptionRow = findRow(scope, "optionProfileId");
        var xHrsRow = findRow(scope, "cancelHours");
        var apiServerRow = findRow(scope, "apiServer");
        if (otherOptionRow) {
            otherOptionRow.style.display = "none";
        }
        if (otherAuthRow) {
            otherAuthRow.style.display = "none";
        }
        if (xHrsRow) {
            xHrsRow.style.display = "none";
        }

        optionPlatformOnChange();
        optionAuthOnChange();
        optionProfileOnChange();
        optionHoursOnChange();

        if (apiServerRow) {
            apiServerRow.style.display = "none";
            if (typeof apiServerRow.next === "function" && apiServerRow.next("tr")) {
                apiServerRow.next("tr").style.display = "none";
            }
        }

        var cancelHoursSelect = findField(scope, "cancelHours", "cancelHours");
        if (cancelHoursSelect && cancelHoursSelect.options.length === 0) {
            for (var i = 1; i < 25; i++) {
                var option = document.createElement("option");
                option.text = i;
                option.value = i;
                cancelHoursSelect.appendChild(option);
            }
        }

        var platformEl = findField(scope, "platform", "platform");
        if (platformEl) {
            platformEl.addEventListener("change", optionPlatformOnChange);
        }
        var authRecordEl = findField(scope, "authRecord", "authRecord");
        if (authRecordEl) {
            authRecordEl.addEventListener("change", optionAuthOnChange);
        }
        var optionProfileEl = findField(scope, "optionProfile", "optionProfile");
        if (optionProfileEl) {
            optionProfileEl.addEventListener("change", optionProfileOnChange);
        }
        var cancelOptionsEl = findField(scope, "cancelOptions", "cancelOptions");
        if (cancelOptionsEl) {
            cancelOptionsEl.addEventListener("change", optionHoursOnChange);
        }
    }

    if (typeof Behaviour !== "undefined" && Behaviour.specify) {
        Behaviour.specify(".qualys-was-build-step-config", "qualys-was-build-step", 0, initBuildStep);
    } else {
        document.addEventListener("DOMContentLoaded", function () {
            document.querySelectorAll(".qualys-was-build-step-config").forEach(initBuildStep);
        });
    }
})();
