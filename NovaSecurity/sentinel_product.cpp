//===-- Security/sentinel_product.cpp ---------------------------*- C++ -*-===//
//
//                 IPSA Software: Sentinel LDK implementation
//
// Copyright (c) 2021 IPSA Power Ltd. All rights reserved.
//===----------------------------------------------------------------------===//
/**
 * @file sentinel_product.cpp
 * @author Luc Valade
 * @brief Sentinel API for IPSA, definition of the Product class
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

#include <memory>
#include <unordered_set>
#include <utility>

#include "sentinel_api.h"

using std::make_unique;
using std::move;
using std::unique_ptr;
using std::unordered_set;

using namespace Sentinel;

struct Product::Impl {
  int busbarLimit_ {0};
  std::unordered_set<Feature> features_;
  std::string name_{ "" };
};

Product::Product() : pImpl {make_unique<Impl>()} {}

Product::Product(const Product& rhs) : pImpl {nullptr}
{
  if (rhs.pImpl) {
    pImpl = make_unique<Impl>(*rhs.pImpl);
  }
}

Product::Product(Product&& rhs) noexcept = default;

Product& Product::operator=(const Product& rhs)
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

Product& Product::operator=(Product&& rhs) noexcept = default;

Product::~Product() = default;

int Product::getBusbarLimit() const { return pImpl->busbarLimit_; }
unordered_set<Feature> Product::getFeatures() const { return pImpl->features_; }
std::string Product::getName() const { return pImpl->name_; }

Feature Product::getFeature(FeatureId featureId) const
{
  Feature key;
  key.id_ = featureId;
  auto feature = pImpl->features_.find(key);

  if (feature != pImpl->features_.end()) {
    return (*feature);
  }

  return Feature {};
}

void Product::setBusbarLimit(int busbarLimit)
{
  pImpl->busbarLimit_ = move(busbarLimit);
}

void Product::insertFeature(Feature feature)
{
  pImpl->features_.insert(move(feature));
}

void Sentinel::Product::setName(std::string name)
{
    pImpl->name_ = move(name);
}

void Product::clearFeatures() { pImpl->features_.clear(); }
