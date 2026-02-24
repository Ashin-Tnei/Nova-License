//===-- Security/sentinel_api.cpp -------------------------------*- C++ -*-===//
//
//                 IPSA Software: Sentinel LDK implementation
//
// Copyright (c) 2021 IPSA Power Ltd. All rights reserved.
//===----------------------------------------------------------------------===//
/**
 * @file sentinel_api.cpp
 * @author Luc Valade
 * @brief Sentinel API for IPSA, definition of the Api class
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

#include "sentinel_api.h"

#include <set>
#include <sstream>
#include <string>

#include "sentinel/hasp_api_cpp.h"
#include "sentinel_.h"

using rapidxml::xml_document;
using std::istringstream;
using std::ostringstream;
using std::set;
using std::stoi;
using std::stoll;
using std::string;

using namespace Sentinel;

Product Api::getProduct(const int64_t& keyId) const
{
  Product product {};

  ostringstream scope;
  scope << "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
        << "<haspscope>"
        << "  <hasp id=\"" << keyId << "\" />"
        << "</haspscope>"
        << "";

  // ----------------------------
  // Retrieve busbar limit
  // ----------------------------
  Chasp hasp {ChaspFeature::fromFeature(static_cast<int>(FeatureId::Key))};
  auto status = hasp.login(vendorCode, scope.str());
  if (!HASP_SUCCEEDED(status)) {
    setErrorInfo(status);
    return Product {};
  }

  string data {getMemoryData(hasp, busbarLimit_address)};
  if (data.empty()) {
    setErrorInfo("BusbarLimit missing from key");
    return Product {};
  }

  std::cout << "busbar limit -- " << data << std::endl; 
  if (!data.compare("Unlimited")) {
    product.setBusbarLimit(busbarLimit_max);
  }
  else {
    product.setBusbarLimit(stoi(data));
  }

  // ----------------------------
  // Retrieve features
  // ----------------------------
  string format {
      "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
      "<haspformat root=\"hasp_info\">"
      "  <hasp>"
      "    <feature>"
      "      <attribute name=\"id\" />"
      "      <attribute name=\"usable\" />"
      "      <element name=\"license\" />"
      "    </feature>"
      "  </hasp>"
      "</haspformat>"};

  string info;
  status = Chasp::getInfo(scope.str(), format, Sentinel::vendorCode, info);
  if (!HASP_SUCCEEDED(status)) {
    setErrorInfo(status);
    return Product {};
  }

  xml_document<> doc;
  if (!xmlParse(doc, info)) {
    return Product {};
  }

  auto haspNode = doc.first_node("hasp_info")->first_node("hasp");

  for (auto node = haspNode->first_node("feature"); node;
       node = node->next_sibling()) {
    Feature feature;
    auto attr = node->first_attribute("id");
    feature.id_ = static_cast<FeatureId>(stoi(attr->value()));

    attr = node->first_attribute("usable");
    istringstream is {attr->value()};
    is >> std::boolalpha >> feature.usable_;

    auto licenceNode = node->first_node("license");
    feature.licenceType_ = licenceNode->first_node("license_type")->value();

    if (!feature.licenceType_.compare(string {"expiration"})) {
      feature.expirationDate_ =
          stoi(licenceNode->first_node("exp_date")->value());
    }
    else if (!feature.licenceType_.compare(string {"trial"})) {
      feature.trialStart_ =
          stoi(licenceNode->first_node("time_start")->value());
      feature.trialTime_ = stoi(licenceNode->first_node("total_time")->value());
    }

    product.insertFeature(feature);
  }
  
  // ----------------------------
  // Retrieve product name -- might be able to use as before but with the product in the format with name attribute as well
  // ----------------------------
  string productFormat{
      "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
      "<haspformat root=\"hasp_info\">"
      "  <hasp>"
      "    <product>"
      "      <attribute name=\"name\" />"
      "    </product>"
      "  </hasp>"
      "</haspformat>" };

  string nameInfo;
  status = Chasp::getInfo(scope.str(), productFormat, Sentinel::vendorCode, nameInfo);
  if (!HASP_SUCCEEDED(status)) {
      setErrorInfo(status);
  }
  else {
      xml_document<> prodDoc;
      if (xmlParse(doc, nameInfo)) {
          haspNode = doc.first_node("hasp_info")->first_node("hasp");
          auto prodNode = haspNode->first_node("product"); 
          auto nameAttr = prodNode->first_attribute("name");
          std::string nameProduct = nameAttr->value();
          product.setName(nameProduct);
      }
  }
  return product;
}

set<int64_t> Api::getAccessibleKeys() const
{
  const char* scope =
      "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
      "<haspscope/>";

  const char* format =
      "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
      "<haspformat root=\"hasp_info\">"
      "  <hasp>"
      "    <attribute name=\"id\" />"
      "  </hasp>"
      "</haspformat>";

  string info;
  auto status = Chasp::getInfo(scope, format, vendorCode, info);
  if (!HASP_SUCCEEDED(status)) {
    setErrorInfo(status);
    return set<int64_t> {};
  }

  xml_document<> doc;
  if (!xmlParse(doc, info)) {
    return set<int64_t> {};
  }

  set<int64_t> accessibleKeys;
  for (auto node = doc.first_node("hasp_info")->first_node("hasp"); node;
       node = node->next_sibling()) {
    auto attr = node->first_attribute("id");

	if (!IsOldHASPKey(stoll(attr->value())))
	{
		accessibleKeys.insert(static_cast<int64_t>(stoll(attr->value())));
	}
  }

  return accessibleKeys;
}

bool Api::IsOldHASPKey(const int64_t& keyId) const
{
	bool result = false;

	ostringstream scope;
	scope << "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
		<< "<haspscope>"
		<< "  <hasp id=\"" << keyId << "\" />"
		<< "</haspscope>"
		<< "";

	Chasp hasp{ ChaspFeature::fromFeature(static_cast<int>(1)) };
	auto status = hasp.login(vendorCode, scope.str());

	if (!HASP_SUCCEEDED(status)) {
		setErrorInfo(status);
		result = true;
	}

	hasp.logout();

	return result;
}
