include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-npu-audit
PKG_VERSION:=3
PKG_RELEASE:=34
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=Enceka <enceka@yeah.net>
NPU_AUDIT_ABI:=$(TOPDIR)/target/linux/airoha/an7581/npu-aux/audit/npu_audit_abi.h
PKG_FILE_DEPENDS:=$(NPU_AUDIT_ABI)

include $(INCLUDE_DIR)/package.mk

define Package/airoha-npu-audit
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Airoha NPU traffic auditor
  DEPENDS:=@TARGET_airoha
endef

define Package/airoha-npu-audit/description
 Native control and JSON snapshots for the ABI v4 traffic auditor on NPU
 cores 4, 5 and 6, with external OAF classification, watchlists and risk scoring.
 Requires a kernel with the Airoha auxiliary NPU and RX16 audit interfaces.
endef

define Package/airoha-npu-audit/conffiles
/etc/config/airoha_npu_audit
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) $(NPU_AUDIT_ABI) $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Os -Wall -Wextra -Werror \
		$(PKG_BUILD_DIR)/airoha-npu-audit.c $(PKG_BUILD_DIR)/oaf.c $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/airoha-npu-audit
endef

define Package/airoha-npu-audit/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/lib/firmware/airoha $(1)/etc/config $(1)/etc/init.d $(1)/etc/airoha-npu-audit
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/airoha-npu-audit $(1)/usr/sbin/
	$(INSTALL_DATA) ./files/npu_audit.bin $(1)/lib/firmware/airoha/
	$(INSTALL_CONF) ./files/airoha_npu_audit.config $(1)/etc/config/airoha_npu_audit
	$(INSTALL_BIN) ./files/airoha-npu-audit.init $(1)/etc/init.d/airoha-npu-audit
endef

$(eval $(call BuildPackage,airoha-npu-audit))
