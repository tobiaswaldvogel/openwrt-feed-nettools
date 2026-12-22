include $(TOPDIR)/rules.mk

LUCI_TITLE:=Preferred access point for Wi-Fi clients
LUCI_DESCRIPTION:=LuCI configuration and status page for prefap: the preferred \
	access point of Wi-Fi clients without roaming logic, such as EV chargers.
LUCI_DEPENDS:=+prefap
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
