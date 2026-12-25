# Iran MikroTik GeoIP Installer
# Requires RouterOS 7 with a working certificate trust store and NTP-synced clock.

:local listUrl "https://raw.githubusercontent.com/hgolshan/iran-mikrotik-iplist/main/iran_ipv4.rsc"
:local listFile "iran_ipv4.rsc"
:local tempFile "iran_ipv4_new.rsc"
:local scriptName "iran-iplist-update"
:local schedulerName "Update-IR-IP"
:local schedulerEvent ("/system script run " . $scriptName)

:log info "Iran GeoIP: installing/updating..."

# Remove any leftover temporary file
:if ([:len [/file find where name=$tempFile]] > 0) do={
    /file remove $tempFile
}

# Download the latest list. Certificate chain is verified; CRL checks are
# skipped because they are a common failure point on routers without CRL access.
:local downloaded false
:do {
    /tool fetch url=$listUrl dst-path=$tempFile check-certificate=yes-without-crl
    :set downloaded true
} on-error={
    :set downloaded false
}

:if ($downloaded) do={
    :local tempId [/file find where name=$tempFile]
    :if ([:len $tempId] = 0) do={
        :set downloaded false
    } else={
        :if ([/file get $tempId size] = 0) do={
            /file remove $tempId
            :set downloaded false
        }
    }
}

:if ($downloaded) do={
    :local oldId [/file find where name=$listFile]
    :if ([:len $oldId] > 0) do={
        /file remove $oldId
    }
    :local newId [/file find where name=$tempFile]
    /file set $newId name=$listFile
    :do {
        /import $listFile
        :log info "Iran GeoIP: list imported."
    } on-error={
        :log error "Iran GeoIP: failed to import list."
    }
} else={
    :log error "Iran GeoIP: failed to download list or downloaded file was empty; existing list left unchanged."
}

# Install or refresh the update script
:if ([:len [/system script find where name=$scriptName]] > 0) do={
    /system script remove [find where name=$scriptName]
}

/system script add \
    name=$scriptName \
    policy=ftp,read,write,test \
    comment="Download and import Iranian IPv4 address lists" \
    source={
    :local listUrl "https://raw.githubusercontent.com/hgolshan/iran-mikrotik-iplist/main/iran_ipv4.rsc"
    :local listFile "iran_ipv4.rsc"
    :local tempFile "iran_ipv4_new.rsc"

    :log info "Iran GeoIP: weekly update started."
    :if ([:len [/file find where name=$tempFile]] > 0) do={
        /file remove $tempFile
    }

    :local downloaded false
    :do {
        /tool fetch url=$listUrl dst-path=$tempFile check-certificate=yes-without-crl
        :set downloaded true
    } on-error={
        :set downloaded false
    }

    :if ($downloaded) do={
        :local tempId [/file find where name=$tempFile]
        :if ([:len $tempId] = 0) do={
            :set downloaded false
        } else={
            :if ([/file get $tempId size] = 0) do={
                /file remove $tempId
                :set downloaded false
            }
        }
    }

    :if ($downloaded) do={
        :local oldId [/file find where name=$listFile]
        :if ([:len $oldId] > 0) do={
            /file remove $oldId
        }
        :local newId [/file find where name=$tempFile]
        /file set $newId name=$listFile
        :do {
            /import $listFile
            :log info "Iran GeoIP: list updated."
        } on-error={
            :log error "Iran GeoIP: import failed."
        }
    } else={
        :log error "Iran GeoIP: download failed or file was empty; existing list kept."
    }
}

# Install or refresh the weekly scheduler
:if ([:len [/system scheduler find where name=$schedulerName]] = 0) do={
    /system scheduler add \
        name=$schedulerName \
        interval=7d \
        start-time=00:00:00 \
        policy=ftp,read,write,test \
        on-event=$schedulerEvent \
        comment="Update Iranian IPv4 address lists weekly"
} else={
    /system scheduler set [find where name=$schedulerName] \
        interval=7d \
        start-time=00:00:00 \
        policy=ftp,read,write,test \
        on-event=$schedulerEvent \
        disabled=no \
        comment="Update Iranian IPv4 address lists weekly"
}

:log info "Iran GeoIP: installation complete."
