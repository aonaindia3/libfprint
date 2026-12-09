// SIGFM algorithm for libfprint

// Copyright (C) 2022 Matthieu CHARETTE <matthieu.charette@gmail.com>
// Copyright (c) 2022 Natasha England-Elbro <ashenglandelbro@protonmail.com>
// Copyright (c) 2022 Timur Mangliev <tigrmango@gmail.com>

// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.

// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.

// You should have received a copy of the GNU Lesser General Public
// License along with this library; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
//

#include "sigfm.hpp"
#include "binary.hpp"
#include "img-info.hpp"

#include "opencv2/core/persistence.hpp"
#include "opencv2/core/types.hpp"
#include "opencv2/features2d.hpp"
#include "opencv2/imgcodecs.hpp"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>

#include <opencv2/opencv.hpp>
#include <vector>

namespace bin {

template<>
struct serializer<SigfmImgInfo> : public std::true_type {
    static void serialize(const SigfmImgInfo& info, stream& out)
    {
        out << info.keypoints << info.descriptors;
    }
};

template<>
struct deserializer<SigfmImgInfo> : public std::true_type {
    static SigfmImgInfo deserialize(stream& in)
    {
        SigfmImgInfo info;
        in >> info.keypoints >> info.descriptors;
        return info;
    }
};
} // namespace bin

namespace {
// Lowe ratio-test threshold for descriptor matching.
constexpr auto distance_match = 0.75;
// Minimum ratio-test matches needed before attempting geometric verification.
constexpr auto min_match = 4;
// RANSAC re-projection tolerance (pixels) for the partial-affine fit.
constexpr auto ransac_reproj = 3.0;
// Largest accepted deviation of the fitted transform's scale from 1. The same
// sensor always images a finger at the same size: genuine matches on this
// sensor fit 0.91-1.09, while chance alignments between different fingers
// come out anywhere from 0.2 to 4.4 (only ~1 in 20 lands within 0.9-1.1).
constexpr auto max_scale_dev = 0.12;
} // namespace

SigfmImgInfo* sigfm_copy_info(SigfmImgInfo* info) { return new SigfmImgInfo{*info}; }

int sigfm_keypoints_count(SigfmImgInfo* info) { return info->keypoints.size(); }
unsigned char* sigfm_serialize_binary(SigfmImgInfo* info, int* outlen)
{
    bin::stream s;
    s << *info;
    *outlen = s.size();
    return s.copy_buffer();
}

SigfmImgInfo* sigfm_deserialize_binary(const unsigned char* bytes, int len)
{
    try {
        bin::stream s{bytes, bytes + len};
        auto info = std::make_unique<SigfmImgInfo>();
        s >> *info;
        return info.release();
    }
    catch (const std::exception&) {
        return nullptr;
    }
}

SigfmImgInfo* sigfm_extract(const SigfmPix* pix, int width, int height)
{
    cv::Mat img;
    img.create(height, width, CV_8UC1);
    std::memcpy(img.data, pix, width * height);

    /* Ridge enhancement for small, low-contrast optical/capacitive frames
     * (Goodix 53x5). The raw frame is dominated by low-frequency pressure and
     * shading gradients; plain SIFT (even after CLAHE) then keypoints that noise
     * rather than identity-specific ridge structure, so different fingers match.
     * Two stages, tuned offline against real captures from this sensor:
     *   1) Local normalisation - subtract a local mean and divide by the local
     *      standard deviation. This removes the pressure/shading blobs and
     *      equalises ridge contrast across the frame.
     *   2) Difference-of-Gaussians band-pass - isolate the ridge-frequency band,
     *      turning soft blur into crisp ridges with repeatable SIFT features.
     * Constants overridable via env for further tuning. */
    double ln = 8.0, lp = 1.0, hp = 5.0;
    if (const char *e = std::getenv("GX_SIGFM_LOCALNORM")) ln = std::atof(e);
    if (const char *e = std::getenv("GX_SIGFM_DOG_LP")) lp = std::atof(e);
    if (const char *e = std::getenv("GX_SIGFM_DOG_HP")) hp = std::atof(e);

    cv::Mat f;
    img.convertTo(f, CV_32F);

    if (ln > 0) {
        cv::Mat mean, mean2, var, sd;
        cv::GaussianBlur(f, mean, cv::Size(0, 0), ln);
        cv::GaussianBlur(f.mul(f), mean2, cv::Size(0, 0), ln);
        cv::max(mean2 - mean.mul(mean), 0.0, var);
        cv::sqrt(var, sd);
        f = (f - mean) / (sd + 1.0);
    }
    if (hp > 0) {
        cv::Mat lo, hi;
        cv::GaussianBlur(f, hi, cv::Size(0, 0), hp);
        if (lp > 0)
            cv::GaussianBlur(f, lo, cv::Size(0, 0), lp);
        else
            lo = f;
        f = lo - hi;
    }

    cv::Mat eq;
    cv::normalize(f, eq, 0, 255, cv::NORM_MINMAX, CV_8U);

    std::vector<cv::KeyPoint> pts;
    cv::Mat descs;
    cv::SIFT::create()->detectAndCompute(eq, cv::noArray(), pts, descs);

    auto* info = new SigfmImgInfo{pts, descs};
    return info;
}

int sigfm_match_detail(SigfmImgInfo* frame, SigfmImgInfo* enrolled,
                       int* raw_inliers, double* scale_out)
{
    if (raw_inliers)
        *raw_inliers = 0;
    if (scale_out)
        *scale_out = 0.0;
    try {
        if (frame->descriptors.empty() || enrolled->descriptors.empty())
            return 0;

        /* Lowe ratio test on the two nearest descriptor neighbours. */
        std::vector<std::vector<cv::DMatch>> points;
        cv::BFMatcher::create()->knnMatch(frame->descriptors,
                                          enrolled->descriptors, points, 2);
        std::vector<cv::Point2f> pf, pe;
        for (const auto& pts : points) {
            if (pts.size() < 2)
                continue;
            if (pts[0].distance < distance_match * pts[1].distance) {
                pf.push_back(frame->keypoints.at(pts[0].queryIdx).pt);
                pe.push_back(enrolled->keypoints.at(pts[0].trainIdx).pt);
            }
        }
        if ((int) pf.size() < min_match)
            return 0;

        /* Geometric verification: fit a partial-affine transform (rotation,
         * uniform scale and translation - the real degrees of freedom of a
         * finger pressed on a flat sensor) with RANSAC and count the inliers.
         * The score is that inlier count. Impostor prints yield a handful of
         * spurious descriptor matches that do NOT agree on any single transform,
         * so their inlier count stays low (almost always <=3 on this sensor,
         * but 5 has been seen), while genuine prints reach 15-50. This
         * bounded, geometry-backed score replaces the old unbounded
         * angle-consistency count that could not separate same-finger from
         * different-finger. */
        std::vector<uchar> inliers;
        cv::Mat m = cv::estimateAffinePartial2D(pf, pe, inliers, cv::RANSAC,
                                                ransac_reproj);
        if (m.empty())
            return 0;
        /* Reject transforms that would rescale the finger: those are chance
         * alignments of unrelated features (one let a different finger reach
         * the threshold with 5 inliers). */
        const double scale = std::hypot(m.at<double>(0, 0), m.at<double>(1, 0));
        const int count = cv::countNonZero(inliers);
        if (raw_inliers)
            *raw_inliers = count;
        if (scale_out)
            *scale_out = scale;
        if (std::fabs(scale - 1.0) > max_scale_dev)
            return 0;
        return count;
    }
    catch (...) {
        return -1;
    }
}

int sigfm_match_score(SigfmImgInfo* frame, SigfmImgInfo* enrolled)
{
    return sigfm_match_detail(frame, enrolled, nullptr, nullptr);
}

void sigfm_free_info(SigfmImgInfo* info) { delete info; }
