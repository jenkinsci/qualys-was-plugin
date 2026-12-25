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

    function initNotifier(marker) {
        var scope = marker.closest("[descriptorid], form, .hetero-list-container > div") || document;
        var descriptorUrl = marker.getAttribute("data-descriptor-url") || "";

        function getInfoAPI(checkUrl) {
            var apiServerEl = findField(scope, "apiServer", "apiServer");
            var credsIdEl = findField(scope, "credsId", "credsId");
            var useProxyEl = findField(scope, "useProxy", null);
            var proxyServerEl = findField(scope, "proxyServer", "proxyServer");
            var proxyPortEl = findField(scope, "proxyPort", "proxyPort");
            var proxyUsernameEl = findField(scope, "proxyUsername", "proxyUsername");
            var proxyPasswordEl = findField(scope, "proxyPassword", "proxyPassword");

            var apiServer = apiServerEl ? apiServerEl.value : "";
            var credsId = credsIdEl ? credsIdEl.value : "";
            var useProxy = useProxyEl ? useProxyEl.checked : false;
            var proxyServer = proxyServerEl ? proxyServerEl.value : "";
            var proxyPort = proxyPortEl ? proxyPortEl.value : "";
            var proxyUsername = proxyUsernameEl ? proxyUsernameEl.value : "";
            var proxyPassword = proxyPasswordEl ? proxyPasswordEl.value : "";

            if (/\S/.test(apiServer) && /\S/.test(credsId)) {
                var parameters = {
                    apiServer: apiServer,
                    credsId: credsId,
                    proxyServer: proxyServer,
                    proxyPort: proxyPort,
                    proxyUsername: proxyUsername,
                    proxyPassword: proxyPassword,
                    useProxy: useProxy
                };

                if (typeof Ajax !== "undefined" && Ajax.Request) {
                    new Ajax.Request(checkUrl + "getWebAppList", {
                        parameters: parameters,
                        onComplete: function (rsp) {
                            updateDropdowns(rsp, "webapp");
                        }
                    });

                    new Ajax.Request(checkUrl + "getAuthRecordList", {
                        parameters: parameters,
                        onComplete: function (rsp) {
                            updateDropdowns(rsp, "authRecord");
                        }
                    });

                    new Ajax.Request(checkUrl + "getOptionProfileList", {
                        parameters: parameters,
                        onComplete: function (rsp) {
                            updateDropdowns(rsp, "optionProfile");
                        }
                    });
                }
            }
        }

        function updateDropdowns(response, list) {
            console.log(response);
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
            if (!optionProfileEl) {
                return;
            }
            var otherOptionRow = findRow(scope, "optionProfileId");
            var profileNameDiv = scope.querySelector("#profileNameDiv") || document.getElementById("profileNameDiv");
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
            if (!cancelOptionsEl) {
                return;
            }
            var xHrsRow = findRow(scope, "cancelHours");
            var hoursDiv = scope.querySelector("#hoursDiv") || document.getElementById("hoursDiv");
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

        function optionPlatformOnChange() {
            var platformEl = findField(scope, "platform", "platform");
            var apiServerRow = findRow(scope, "apiServer");
            if (!platformEl || !apiServerRow) {
                return;
            }
            apiServerRow.style.display = platformEl.value === "PCP" ? "table-row" : "none";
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

        optionAuthOnChange();
        optionProfileOnChange();
        optionHoursOnChange();
        optionPlatformOnChange();

        var platformEl = findField(scope, "platform", "platform");
        if (platformEl && platformEl.value === "PCP" && apiServerRow) {
            apiServerRow.style.display = "table-row";
            if (typeof apiServerRow.next === "function" && apiServerRow.next()) {
                apiServerRow.next().style.display = "table-row";
            }
        }

        var optionProfileEl = findField(scope, "optionProfile", "optionProfile");
        if (optionProfileEl && optionProfileEl.value === "other" && otherOptionRow) {
            otherOptionRow.style.display = "table-row";
            if (typeof otherOptionRow.next === "function" && otherOptionRow.next()) {
                otherOptionRow.next().style.display = "table-row";
            }
        }

        var authRecordEl = findField(scope, "authRecord", "authRecord");
        if (authRecordEl && authRecordEl.value === "other" && otherAuthRow) {
            otherAuthRow.style.display = "table-row";
            if (typeof otherAuthRow.next === "function" && otherAuthRow.next()) {
                otherAuthRow.next().style.display = "table-row";
            }
        }

        var cancelOptionsEl = findField(scope, "cancelOptions", "cancelOptions");
        if (cancelOptionsEl && cancelOptionsEl.value === "xhours" && xHrsRow) {
            xHrsRow.style.display = "table-row";
        }

        if (platformEl) {
            platformEl.addEventListener("change", optionPlatformOnChange);
        }
        if (authRecordEl) {
            authRecordEl.addEventListener("change", optionAuthOnChange);
        }
        if (optionProfileEl) {
            optionProfileEl.addEventListener("change", optionProfileOnChange);
        }
        if (cancelOptionsEl) {
            cancelOptionsEl.addEventListener("change", optionHoursOnChange);
        }

        var triggerGetInfo = function () {
            getInfoAPI(descriptorUrl);
        };
        var credsIdEl = findField(scope, "credsId", "credsId");
        if (credsIdEl) {
            credsIdEl.addEventListener("change", triggerGetInfo);
        }
        var proxyServerEl = findField(scope, "proxyServer", "proxyServer");
        if (proxyServerEl) {
            proxyServerEl.addEventListener("change", triggerGetInfo);
        }
        var proxyPortEl = findField(scope, "proxyPort", "proxyPort");
        if (proxyPortEl) {
            proxyPortEl.addEventListener("change", triggerGetInfo);
        }
    }

    if (typeof Behaviour !== "undefined" && Behaviour.specify) {
        Behaviour.specify(".qualys-was-notifier-config", "qualys-was-notifier", 0, initNotifier);
    } else {
        document.addEventListener("DOMContentLoaded", function () {
            document.querySelectorAll(".qualys-was-notifier-config").forEach(initNotifier);
        });
    }
})();
