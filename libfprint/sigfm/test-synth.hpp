// Synthetic fingerprint generator for matcher tests. Contains and needs no
// biometric data: every "finger" is grown from a random seed.
// Grows ridges from random noise by repeatedly applying Gabor filters that
// follow a smooth orientation field (the SFinGe idea): the result has ridge
// flow, endings and bifurcations like a real print. Deterministic per seed.
#pragma once
#include <opencv2/opencv.hpp>
#include <cmath>

namespace synth {

// Tuned so a 108x88 touch gives SIFT a keypoint count in the range of real
// captures, with genuine/impostor separation like the real sensor's.
constexpr double DETAIL = 0.3;   // strength of pore/skin texture
constexpr double ELASTIC = 2.5;  // per-touch skin stretch, px
constexpr double PRESS = 0.6;    // per-touch contact unevenness (0..1)
constexpr int NOISE = 14;        // sensor noise sigma, grey levels

// Orientation field: a core-like singularity at (cx, cy) plus a gentle
// seed-dependent swirl, so different "fingers" have different flow.
static cv::Mat orientation_field(int size, double cx, double cy, cv::RNG& rng)
{
    cv::Mat th(size, size, CV_32F);
    double a1 = rng.uniform(-0.6, 0.6), a2 = rng.uniform(-0.6, 0.6);
    double f1 = rng.uniform(0.01, 0.03), f2 = rng.uniform(0.01, 0.03);
    for (int y = 0; y < size; y++)
        for (int x = 0; x < size; x++)
            th.at<float>(y, x) = (float) (0.5 * std::atan2(y - cy, x - cx)
                                          + a1 * std::sin(f1 * x) + a2 * std::cos(f2 * y));
    return th;
}

// size x size 8-bit ridge pattern, ridge period `period` px.
static cv::Mat fingerprint(int size, unsigned seed, double period = 8.0)
{
    cv::RNG rng(seed);
    cv::Mat th = orientation_field(size, rng.uniform(0.3, 0.7) * size,
                                   rng.uniform(0.3, 0.7) * size, rng);
    cv::Mat img(size, size, CV_32F);
    rng.fill(img, cv::RNG::UNIFORM, -1.0, 1.0);
    const int nb = 16;
    std::vector<cv::Mat> kernels;
    for (int b = 0; b < nb; b++) {
        // ridges run along theta: the Gabor wave varies across them
        double t = M_PI * b / nb;
        kernels.push_back(cv::getGaborKernel(cv::Size(15, 15), 3.0, t + M_PI / 2,
                                             period, 1.0, 0, CV_32F));
    }
    for (int it = 0; it < 10; it++) {
        std::vector<cv::Mat> resp(nb);
        for (int b = 0; b < nb; b++)
            cv::filter2D(img, resp[b], CV_32F, kernels[b]);
        cv::Mat next(size, size, CV_32F);
        for (int y = 0; y < size; y++)
            for (int x = 0; x < size; x++) {
                double t = th.at<float>(y, x);
                t = std::fmod(t + 2 * M_PI, M_PI);
                int b = (int) std::lround(t / M_PI * nb) % nb;
                next.at<float>(y, x) = resp[b].at<float>(y, x);
            }
        cv::Scalar m, sd;
        cv::meanStdDev(next, m, sd);
        img = (next - m[0]) / (sd[0] + 1e-6);
        // soft clipping keeps ridges binary-ish so endings form
        for (int y = 0; y < size; y++)
            for (int x = 0; x < size; x++)
                img.at<float>(y, x) = std::tanh(1.5f * img.at<float>(y, x));
    }
    // Skin detail that belongs to the finger (identical on every touch):
    // sweat pores along the ridges, uneven ridge strength, patchy contact.
    cv::Mat detail(size, size, CV_32F);
    rng.fill(detail, cv::RNG::NORMAL, 0, 1);
    cv::GaussianBlur(detail, detail, cv::Size(0, 0), 1.2);
    cv::Mat patch(size, size, CV_32F);
    rng.fill(patch, cv::RNG::NORMAL, 0, 1);
    cv::GaussianBlur(patch, patch, cv::Size(0, 0), 10);
    cv::normalize(patch, patch, 0.45, 1.0, cv::NORM_MINMAX);
    img = img.mul(patch) + DETAIL * detail;
    for (int k = 0; k < size * size / 60; k++) {          // pores
        cv::Point p(rng.uniform(0, size), rng.uniform(0, size));
        if (img.at<float>(p) > 0.3f)
            cv::circle(img, p, 1, cv::Scalar(-1.2), -1, cv::LINE_AA);
    }
    cv::Mat out;
    cv::normalize(img, out, 0, 255, cv::NORM_MINMAX, CV_8U);
    return out;
}

// A 108x88 "touch": the field rotated by deg, scaled, shifted by (dx, dy) px
// about its centre, then sensor-like noise. Same as a finger landing
// differently on the sensor.
static cv::Mat touch(const cv::Mat& field, double deg, double scale, double dx,
                     double dy, unsigned noise_seed, int w = 108, int h = 88)
{
    cv::Point2f c(field.cols / 2.0f, field.rows / 2.0f);
    cv::Mat m = cv::getRotationMatrix2D(c, deg, scale);
    m.at<double>(0, 2) += dx - (c.x - w / 2.0);
    m.at<double>(1, 2) += dy - (c.y - h / 2.0);
    cv::Mat out;
    cv::warpAffine(field, out, m, cv::Size(w, h), cv::INTER_LINEAR, cv::BORDER_REFLECT);
    cv::RNG rng(noise_seed);
    // Skin stretches differently on every touch: smooth random displacement
    // field (amplitude ~ELASTIC px), plus uneven contact pressure.
    cv::Mat dx_(h, w, CV_32F), dy_(h, w, CV_32F), mx(h, w, CV_32F), my(h, w, CV_32F);
    rng.fill(dx_, cv::RNG::NORMAL, 0, 1); rng.fill(dy_, cv::RNG::NORMAL, 0, 1);
    cv::GaussianBlur(dx_, dx_, cv::Size(0, 0), 14); cv::GaussianBlur(dy_, dy_, cv::Size(0, 0), 14);
    cv::normalize(dx_, dx_, -ELASTIC, ELASTIC, cv::NORM_MINMAX);
    cv::normalize(dy_, dy_, -ELASTIC, ELASTIC, cv::NORM_MINMAX);
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) { mx.at<float>(y, x) = x + dx_.at<float>(y, x); my.at<float>(y, x) = y + dy_.at<float>(y, x); }
    cv::Mat warped; cv::remap(out, warped, mx, my, cv::INTER_LINEAR, cv::BORDER_REFLECT);
    cv::Mat press(h, w, CV_32F); rng.fill(press, cv::RNG::NORMAL, 0, 1);
    cv::GaussianBlur(press, press, cv::Size(0, 0), 12);
    cv::normalize(press, press, 1.0 - PRESS, 1.0, cv::NORM_MINMAX);
    cv::Mat wf; warped.convertTo(wf, CV_32F);
    wf = (wf - 128).mul(press) + 128;
    wf.convertTo(out, CV_8U);
    cv::Mat noise(out.size(), CV_8S);
    rng.fill(noise, cv::RNG::NORMAL, 0, NOISE);
    cv::Mat o16; out.convertTo(o16, CV_16S); o16 += noise;
    o16.convertTo(out, CV_8U);
    return out;
}

} // namespace synth
