//===-- Security/sentinel_base.cpp ------------------------------*- C++ -*-===//
//
//                 IPSA Software: Sentinel LDK implementation
//
// Copyright (c) 2021 IPSA Power Ltd. All rights reserved.
//===----------------------------------------------------------------------===//
/**
 * @file sentinel_base.cpp
 * @author Luc Valade
 * @brief Sentinel API for IPSA, definition of the Base class
 */
//===----------------------------------------------------------------------===//
/** This file respects modern coding style and formating, to be in line with
 * the IPSA X project.
 * It was formated thanks to clang-format, with the belowed parameters: 
# Clang format based on Google style
BasedOnStyle: Google
# Stroustrup brace breaking style: function, else & catch
BreakBeforeBraces: Stroustrup
# Force pointer to the type for C++
DerivePointerAlignment: false
PointerAlignment: Left
 */
//===----------------------------------------------------------------------===//

#include "PrecompiledSecurity.h"
#include <exception>
#include <sstream>
#include <string>

#include "sentinel/hasp_api_cpp.h"
#include "sentinel_.h"
#include "sentinel_api.h"

using rapidxml::xml_document;
using std::ostringstream;
using std::string;

using namespace Sentinel;

string Base::toStr(FeatureId featureId) const
{
  switch (featureId) {
    case FeatureId::Key:
      return string {"Sentinel key"};
    case FeatureId::Base:
      return string {"Load-flow & fault level"};
    case FeatureId::Transient:
      return string {"Transient stability"};
    case FeatureId::Protection:
      return string {"Over-current protection"};
    case FeatureId::Harmonics:
      return string {"Harmonics"};
    case FeatureId::Reliability:
      return string {"Reliability"};
    case FeatureId::Unbalanced:
      return string {"Unbalanced system"};
    case FeatureId::ArcFlash:
      return string {"Arc-flash"};
	case FeatureId::UDM:
		return string{"UDM"};
	case FeatureId::DC:
		return string{"DC module"};
	case FeatureId::CIMImport:
		return string{ "CIM Import" };
	case FeatureId::CIMExport:
		return string{ "CIM Export" };
    case FeatureId::NetCapTool:
        return string{ "Network capacity" };
    default:
      return string {"Invalid value"};
  }
}

string Base::toShortStr(FeatureId featureId) const
{
	switch (featureId) {
	case FeatureId::Key:
		return string{ "Sentinel key" };
	case FeatureId::Base:
		return string{ "BASE" };
	case FeatureId::Transient:
		return string{ "TrSt" };
	case FeatureId::Protection:
		return string{ "OCPr" };
	case FeatureId::Harmonics:
		return string{ "Harm" };
	case FeatureId::Reliability:
		return string{ "Reli" };
	case FeatureId::Unbalanced:
		return string{ "UnLF" };
	case FeatureId::ArcFlash:
		return string{ "ArcF" };
	case FeatureId::UDM:
		return string{ "UDM" };
	case FeatureId::DC:
		return string{ "DCNe" };
	case FeatureId::CIMImport:
		return string{ "CimI" };
	case FeatureId::CIMExport:
		return string{ "CimE" };
    case FeatureId::NetCapTool:
        return string{ "NetCap" };
	default:
		return string{ "Invalid value" };
	}
}

string Base::toStr(haspStatus status) const
{
  switch (status) {
    case HASP_STATUS_OK:
      return string {"Request successfully completed"};
    case HASP_MEM_RANGE:
      return string {"Request exceeds memory range of a Sentinel file"};
    case HASP_INV_PROGNUM_OPT:
      return string {
          "Legacy HASP HL Run-time API: Unknown/Invalid Feature ID option"};
    case HASP_INSUF_MEM:
      return string {"System is out of memory"};
    case HASP_TMOF:
      return string {"Too many open Features/login sessions"};
    case HASP_ACCESS_DENIED:
      return string {
          "Access to Feature, Sentinel protection key or functionality denied"};
    case HASP_INCOMPAT_FEATURE:
      return string {"Legacy decryption function cannot work on Feature"};
    case HASP_HASP_NOT_FOUND:  // HASP_CONTAINER_NOT_FOUND (Deprecated)
      return string {"Sentinel protection key not available"};
    case HASP_TOO_SHORT:
      return string {
          "Encrypted/decrypted data length too short to execute function call"};
    case HASP_INV_HND:
      return string {"Invalid login handle passed to function"};
    case HASP_INV_FILEID:
      return string {"Specified File ID not recognized by API"};
    case HASP_OLD_DRIVER:
      return string {"Installed driver or daemon too old to execute function"};
    case HASP_NO_TIME:
      return string {"Real-time clock (rtc) not available"};
    case HASP_SYS_ERR:
      return string {"Generic error from host system call"};
    case HASP_NO_DRIVER:
      return string {"Required driver not installed"};
    case HASP_INV_FORMAT:
      return string {"Invalid XML format"};
    case HASP_REQ_NOT_SUPP:
      return string {
          "Unable to execute function in this context; the requested "
          "functionality is not implemented"};
    case HASP_INV_UPDATE_OBJ:
      return string {
          "Binary data passed to function does not contain valid update"};
    case HASP_KEYID_NOT_FOUND:
      return string {"Sentinel protection key not found"};
    case HASP_INV_UPDATE_DATA:
      return string {
          "Required XML tags not found; Contents in binary data are missing or "
          "invalid"};
    case HASP_INV_UPDATE_NOTSUPP:
      return string {"Update request not supported by Sentinel protection key"};
    case HASP_INV_UPDATE_CNTR:
      return string {"Update counter set incorrectly"};
    case HASP_INV_VCODE:
      return string {"Invalid Vendor Code passed"};
    case HASP_ENC_NOT_SUPP:
      return string {
          "Sentinel protection key does not support encryption type"};
    case HASP_INV_TIME:
      return string {"Passed time value outside supported value range"};
    case HASP_NO_BATTERY_POWER:
      return string {"Real-time clock battery out of power"};
    case HASP_NO_ACK_SPACE:
      return string {
          "Acknowledge data requested by update, but ack_data parameter is "
          "NULL"};
    case HASP_RDP_DETECTED:  // HASP_TS_DETECTED (terminal server)
      return string {"Program running on a Remote Desktop"};
    case HASP_FEATURE_TYPE_NOT_IMPL:
      return string {"Requested Feature type not implemented"};
    case HASP_UNKNOWN_ALG:
      return string {"Unknown algorithm used in H2R/V2C file"};
    case HASP_INV_SIG:
      return string {"Signature verification operation failed"};
    case HASP_FEATURE_NOT_FOUND:
      return string {"Requested Feature not available"};
    case HASP_NO_LOG:
      return string {"Access log not enabled"};
    case HASP_LOCAL_COMM_ERR:
      return string {
          "Communication error between API and local Sentinel License Manager"};
    case HASP_UNKNOWN_VCODE:
      return string {"Vendor Code not recognized by API"};
    case HASP_INV_SPEC:
      return string {"Invalid XML specification"};
    case HASP_INV_SCOPE:
      return string {"Invalid XML scope"};
    case HASP_TOO_MANY_KEYS:
      return string {"Too many Sentinel protection keys match the scope"};
    case HASP_TOO_MANY_USERS:
      return string {"Too many concurrent user sessions currently connected"};
    case HASP_BROKEN_SESSION:
      return string {"Session been interrupted"};
    case HASP_REMOTE_COMM_ERR:
      return string {
          "Communication error between local and remote Sentinel License "
          "Managers"};
    case HASP_FEATURE_EXPIRED:
      return string {"Feature expired"};
    case HASP_OLD_LM:
      return string {"Sentinel License Manager version too old"};
    case HASP_DEVICE_ERR:
      return string {
          "Input/Output error occurred in secure storage area of Sentinel SL "
          "key OR a USB error occurred when communicating with a Sentinel HL "
          "key"};
    case HASP_UPDATE_BLOCKED:
      return string {
          "Update installation not permitted; This update was already applied"};
    case HASP_TIME_ERR:
      return string {"System time has been tampered with"};
    case HASP_SCHAN_ERR:
      return string {"Communication error occurred in secure channel"};
    case HASP_STORAGE_CORRUPT:
      return string {
          "Corrupt data exists in secure storage area of Sentinel SL "
          "protection key"};
    case HASP_NO_VLIB:
      return string {"Unable to find Vendor library"};
    case HASP_INV_VLIB:
      return string {"Unable to load Vendor library"};
    case HASP_SCOPE_RESULTS_EMPTY:
      return string {"Unable to locate any Feature matching scope"};
    case HASP_VM_DETECTED:
      return string {"Program running on a virtual machine"};
    case HASP_HARDWARE_MODIFIED:
      return string {
          "Sentinel SL key incompatible with machine hardware; Sentinel SL key "
          "is locked to different hardware."};
    case HASP_USER_DENIED:
      return string {"Login denied because of user restrictions"};
    case HASP_UPDATE_TOO_OLD:
      return string {
          "Trying to install a V2C file with an update counter that is out of "
          "sequence with the update counter on the Sentinel protection key. "
          "The update counter value in the V2C file is lower than the value in "
          "Sentinel protection key."};
    case HASP_UPDATE_TOO_NEW:
      return string {
          "Trying to install a V2C file with an update counter that is out of "
          "sequence with update counter in the Sentinel protection key. The "
          "first value in the V2C file is greater than the value in the "
          "Sentinel protection key."};
    case HASP_OLD_VLIB:
      return string {"Vendor library version too old"};
    case HASP_UPLOAD_ERROR:
      return string {"Upload via ACC failed, e.g. because of illegal format"};
    case HASP_INV_RECIPIENT:
      return string {"Invalid XML \"recipient\" parameter"};
    case HASP_INV_ACTION:  // HASP_INV_DETACH_ACTION (deprecated)
      return string {"Invalid XML \"action\" parameter"};
    case HASP_TOO_MANY_PRODUCTS:
      return string {"Scope does not specify a unique Product"};
    case HASP_INV_PRODUCT:
      return string {"Invalid Product information"};
    case HASP_UNKNOWN_RECIPIENT:
      return string {
          "Unknown Recipient; update can only be applied to the Recipient "
          "specified in hasp_detach(), and not to this computer"};
    case HASP_INV_DURATION:
      return string {"Invalid duration"};
    case HASP_CLONE_DETECTED:
      return string {"Cloned secure storage area detected"};
    case HASP_UPDATE_ALREADY_ADDED:
      return string {"Specified V2C update already installed in the LLM"};
    case HASP_HASP_INACTIVE:
      return string {"Specified Hasp Id is in Inactive state"};
    case HASP_NO_DETACHABLE_FEATURE:  // HASP_NO_DEATCHABLE_FEATURE
      return string {"No detachable feature exists"};
    case HASP_TOO_MANY_HOSTS:
      return string {"Scope does not specify a unique host"};
    case HASP_REHOST_NOT_ALLOWED:
      return string {"Rehost is not allowed for any license"};
    case HASP_LICENSE_REHOSTED:
      return string {"License is rehosted to other machine"};
    case HASP_REHOST_ALREADY_APPLIED:
      return string {"Old rehost license try to apply"};
    case HASP_CANNOT_READ_FILE:
      return string {"File not found or access denied"};
    case HASP_EXTENSION_NOT_ALLOWED:
      return string {
          "Extension of license not allowed as number of detached licenses is "
          "greater than current concurrency count"};
    case HASP_DETACH_DISABLED:
      return string {
          "Detach of license not allowed as product contains VM disabled "
          "feature and host machine is a virtual machine"};
    case HASP_REHOST_DISABLED:
      return string {
          "Rehost of license not allowed as container contains VM disabled "
          "feature and host machine is a virtual machine"};
    case HASP_DETACHED_LICENSE_FOUND:
      return string {
          "Format SL-AdminMode or migrate SL-Legacy to SL-AdminMode not "
          "allowed as container has detached license"};
    case HASP_RECIPIENT_OLD_LM:
      return string {
          "Recipient of the requested operation is older than expected"};
    case HASP_SECURE_STORE_ID_MISMATCH:
      return string {"Secure storage ID mismatch"};
    case HASP_DUPLICATE_HOSTNAME:
      return string {
          "Duplicate Hostname found while key contains Hostname "
          "Fingerprinting"};
    case HASP_MISSING_LM:
      return string {
          "The Sentinel License Manager is required for this operation"};
    case HASP_FEATURE_INSUFFICIENT_EXECUTION_COUNT:
      return string {
          "Attempting to consume multiple executions during log in to a "
          "Feature. However, the license for the Feature does not contain "
          "enough remaining executions"};
    case HASP_INCOMPATIBLE_PLATFORM:
      return string {
          "Attempting to perform an operation not compatible with target "
          "platform"};
    case HASP_HASP_DISABLED:
      return string {"The key is disabled due to suspected tampering"};
    case HASP_SHARING_VIOLATION:
      return string {"The key is inaccessible due to sharing"};
    case HASP_KILLED_SESSION:
      return string {
          "The session was killed due a network malfunction or manually from "
          "ACC"};
    case HASP_VS_DETECTED:
      return string {"Program running on a virtual storage"};
    case HASP_NO_API_DYLIB:
      return string {"API dispatcher: API for this Vendor Code was not found"};
    case HASP_INV_API_DYLIB:
      return string {
          "API dispatcher: Unable to load API; DLL possibly corrupt?"};
    case HASP_INVALID_OBJECT:
      return string {"Object incorrectly initialized"};
    case HASP_INVALID_PARAMETER:
      return string {"Invalid function parameter"};
    case HASP_ALREADY_LOGGED_IN:
      return string {"Logging in twice to the same object"};
    case HASP_ALREADY_LOGGED_OUT:
      return string {"Logging out twice of the same object"};
    case HASP_OPERATION_FAILED:
      return string {"Incorrect use of system or platform"};
    case HASP_NO_EXTBLOCK:
      return string {
          "Internal use: no classic memory extension block available"};
    case HASP_INV_PORT_TYPE:
      return string {"Internal use: invalid port type"};
    case HASP_INV_PORT:
      return string {"Internal use: invalid port value"};
    case HASP_NET_DLL_BROKEN:
      return string {"Dot-Net DLL found broken"};
    case HASP_NOT_IMPL:
      return string {"Requested function not implemented"};
    case HASP_INT_ERR:
      return string {"Internal error occurred in API"};
    default:
      return string {"Invalid value"};
  }
}

string Base::getErrorInfo() const { return errorInfo_; }

// protected
bool Base::xmlParse(xml_document<>& doc, string& info) const
{
  try {
    doc.parse<rapidxml::parse_default>(&info[0]);
  }
  catch (const rapidxml::parse_error& e) {
    ostringstream os;
    os << "XML parse error: " << e.what();
    errorInfo_ = os.str();
    return false;
  }
  catch (const std::exception& e) {
    setErrorInfo(e);
    return false;
  }

  return true;
}

// protected
void Base::setErrorInfo(haspStatus status) const
{
  ostringstream os;
  os << "Licensing API error " << status << ": " << toStr(status);
  errorInfo_ = os.str();
}

// protected
void Base::setErrorInfo(FeatureId featureId, string&& info) const
{
  ostringstream os;
  os << "Feature \"" << toStr(featureId) << "\" " << info;
  errorInfo_ = os.str();
}

// protected
void Base::setErrorInfo(const std::exception& e) const
{
  ostringstream os;
  os << "STD error: " << e.what();
  errorInfo_ = os.str();
}

// protected
string Base::getMemoryData(const Chasp& hasp, hasp_size_t pos) const
{
  ChaspFile file {hasp.getFile(ChaspFile::fileReadOnly)};
  file.setFilePos(pos);

  string data;
  auto status = file.read(data);
  if (!HASP_SUCCEEDED(status)) {
    setErrorInfo(status);
    return string {};
  }

  return data;
}