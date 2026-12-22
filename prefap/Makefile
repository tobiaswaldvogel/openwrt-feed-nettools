include $(TOPDIR)/rules.mk

PKG_NAME:=prefap
PKG_VERSION:=1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=Tobias Waldvogel <tobias.waldvogel@gmail.com>
PKG_LICENSE:=GPL-2.0-or-later

include $(INCLUDE_DIR)/package.mk

define Package/prefap
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Preferred access point for Wi-Fi clients
  PKGARCH:=all
  DEPENDS:=+ucode +ucode-mod-socket +ucode-mod-ubus +ucode-mod-uci +ucode-mod-uloop +ucode-mod-log
endef

define Package/prefap/description
  Moves Wi-Fi clients without roaming logic, such as EV chargers, back to
  their preferred access point once it is online again: the APs announce
  their clients to each other, and a client on the wrong AP is disconnected
  so it reconnects to the preferred one.
endef

define Package/prefap/conffiles
/etc/config/prefap
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/prefap/install
	$(INSTALL_DIR) $(1)/usr/share/ucode/prefap
	$(INSTALL_BIN) ./ucode/prefap/prefap.uc $(1)/usr/share/ucode/prefap/

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/prefap.init $(1)/etc/init.d/prefap

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/prefap.config $(1)/etc/config/prefap

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/prefap.defaults $(1)/etc/uci-defaults/90-prefap
endef

$(eval $(call BuildPackage,prefap))
