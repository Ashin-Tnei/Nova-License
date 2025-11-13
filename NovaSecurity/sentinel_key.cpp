//===-- Security/sentinel_key.cpp -------------------------------*- C++ -*-===//
//
//                 IPSA Software: Sentinel LDK implementation
//
// Copyright (c) 2021 IPSA Power Ltd. All rights reserved.
//===----------------------------------------------------------------------===//
/**
 * @file sentinel_key.cpp
 * @author Luc Valade
 * @brief Sentinel API for IPSA, definition of the Key class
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

#include <cstring>
#include <ctime>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>

#include "rapidxml_ext.h"
#include "sentinel/hasp_api_cpp.h"
#include "sentinel_.h"
#include "sentinel_api.h"

using rapidxml::xml_document;
using std::istringstream;
using std::make_unique;
using std::move;
using std::ostringstream;
using std::string;
using std::unique_ptr;

using namespace Sentinel;

struct Key::Impl {
  int64_t keyId_ {0};
  string type_;
  Product product_;
  std::unordered_map<FeatureId, Chasp> activeFeatures_;
  time_t releaseDate_ {0};
};

Key::Key(time_t releaseDate) : pImpl {make_unique<Impl>()}
{
  pImpl->keyId_ = 0;
  pImpl->releaseDate_ = move(releaseDate);
}

Key::Key(const Key& rhs) : pImpl {nullptr}
{
  if (rhs.pImpl) {
    pImpl = make_unique<Impl>(*rhs.pImpl);
  }
}

//Key::Key(Key&& rhs) noexcept = default;
Key::Key(Key&& rhs) noexcept
{
	if (rhs.pImpl) {
		pImpl = make_unique<Impl>(move(*rhs.pImpl));
	}
}

Key& Key::operator=(const Key& rhs)
{
  if (!rhs.pImpl) {
    pImpl.reset();
  }
  else if (!pImpl) {
    pImpl = make_unique<Impl>(*rhs.pImpl);
  }
  else {
    *pImpl = *rhs.pImpl;
  }

  return *this;
}

// Key& Key::operator=(Key&& rhs) noexcept = default;
Key& Key::operator=(Key&& rhs) noexcept
{
	if (!rhs.pImpl) {
		pImpl.reset();
	} else if (!pImpl) {
		pImpl = make_unique<Impl>(move(*rhs.pImpl));
	} else {
		*pImpl = move(*rhs.pImpl);
	}

	return *this;
}
Key::~Key() = default;

bool Key::login(int64_t keyId)
{
  logout();
  pImpl->keyId_ = move(keyId);
  return login(FeatureId::Key);
}

void Key::setKeyId(int64_t keyId)
{
	pImpl->keyId_ = move(keyId);
}

bool Key::login(FeatureId featureId)
{
  ostringstream scope;
  scope << "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
        << "<haspscope>"
        << "  <hasp id=\"" << pImpl->keyId_ << "\" />"
        << "</haspscope>"
        << "";

  Chasp hasp {ChaspFeature::fromFeature(static_cast<int>(featureId))};
  auto status = hasp.login(vendorCode, scope.str());

  if (!HASP_SUCCEEDED(status)) {
    setErrorInfo(status);
    return false;
  }

  if (featureId == FeatureId::Key) {
    if (!checkVersion(hasp)) {
      return false;
    }

    string format {
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
        "<haspformat root=\"hasp_info\">"
        "  <hasp>"
        "    <attribute name=\"type\" />"
        "  </hasp>"
        "</haspformat>"};

    string info;
    auto status =
        Chasp::getInfo(scope.str(), format, Sentinel::vendorCode, info);
    if (!HASP_SUCCEEDED(status)) {
      setErrorInfo(status);
      return false;
    }

    xml_document<> doc;
    if (!xmlParse(doc, info)) {
      return false;
    }

    auto node = doc.first_node("hasp_info")->first_node("hasp");
    pImpl->type_ = node->first_attribute("type")->value();

    updateProduct();

    return true;
  }

  pImpl->activeFeatures_.insert(std::make_pair(featureId, hasp));
  return true;
}

void Key::logout()
{
  pImpl->keyId_ = 0;
  pImpl->type_.clear();
  pImpl->product_ = Product {};
  pImpl->activeFeatures_.clear();
  pImpl->releaseDate_ = 0;
}

bool Key::logout(FeatureId featureId)
{
  auto it = pImpl->activeFeatures_.find(featureId);

  if (it != pImpl->activeFeatures_.end()) {
    auto status = it->second.logout();
    if (!HASP_SUCCEEDED(status)) {
      setErrorInfo(status);
      return false;
    }

    pImpl->activeFeatures_.erase(it);
  }

  return true;
}

bool Key::check(FeatureId featureId) const
{
  Chasp hasp;
  try {
      std::cout << "activefeatures count "<< pImpl->activeFeatures_.size() << std::endl;
    hasp = pImpl->activeFeatures_.at(featureId);
  }
  catch (const std::out_of_range&) {
    setErrorInfo(featureId, "not activated");
    return false;
  }

  const string format {
      "<haspformat root=\"hasp_info\">"
      "  <feature>"
      "   <attribute name=\"usable\" />"
      "  </feature>"
      "</haspformat>"};

  string info;
  auto status = hasp.getSessionInfo(format, info);

  if (!HASP_SUCCEEDED(status)) {
    setErrorInfo(status);
    return false;
  }

  xml_document<> doc;
  if (!xmlParse(doc, info)) {
    return false;
  }

  auto node = doc.first_node("hasp_info")->first_node("feature");
  auto attr = node->first_attribute("usable");
  bool usable {false};
  istringstream is {attr->value()};
  is >> std::boolalpha >> usable;

  return usable;
}

int Key::getBusbarLimit() const { return pImpl->product_.getBusbarLimit(); }

// private
bool Key::checkVersion(const Chasp& hasp) const
{
  string data {getMemoryData(hasp, endOfSupport_address)};
  if (data.empty()) {
    return false;
  }

  if (data == "YYYY-MM-DD")
  {
	  ostringstream os;
	  os << "Your maintenance and support subscription end data has not been set correctly: " << data << ". "
		  << "Please contact the Ipsa support team.";
	  setErrorInfo(move(os.str()));
	  return false;
  }

  std::tm end_of_support {};
  end_of_support.tm_year = std::stoi(data.substr(0, 4)) - 1900;
  end_of_support.tm_mon = std::stoi(data.substr(5, 2)) - 1;
  end_of_support.tm_mday = std::stoi(data.substr(8, 2));

  if (pImpl->releaseDate_ > std::mktime(&end_of_support)) {
    ostringstream os;
    os << "Your maintenance and support subscription ends the " << data
       << ". You cannot activate an IPSA version released after the " << data
       << " with this licence.";
    setErrorInfo(move(os.str()));
    return false;
  }

  return true;
}

Product Key::getProduct() const { return pImpl->product_; }

void Key::updateProduct()
{
  Api api;
  pImpl->product_ = api.getProduct(pImpl->keyId_);
}

int64_t Key::getKeyId() const { return pImpl->keyId_; }

string Key::getType() const { return pImpl->type_; }