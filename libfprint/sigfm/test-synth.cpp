// Matcher behaviour tests on synthetic fingerprints (see test-synth.hpp).
// Standalone (OpenCV only), run by `meson test`. They check what SIGFM must
// do, not how accurate it is on real fingers -- that needs a real finger.
#include "sigfm.hpp"
#include "test-synth.hpp"

#include <algorithm>
#include <cstdio>
#include <vector>

static int failures = 0;
#define CHECK(cond, ...) do {                                         \
        printf("  %s ", (cond) ? "PASS" : "FAIL"); printf(__VA_ARGS__); \
        printf("\n"); if (!(cond)) failures++; } while (0)

static constexpr int THRESHOLD = 5; // bz3_threshold in fpi-print.c

struct Info {
    SigfmImgInfo* p;
    explicit Info(const cv::Mat& m) : p(sigfm_extract(m.data, m.cols, m.rows)) {}
    ~Info() { sigfm_free_info(p); }
    Info(const Info&) = delete;
    Info& operator=(const Info&) = delete;
};

static int score(const cv::Mat& probe, const Info& enrolled, int* raw = nullptr,
                 double* scale = nullptr)
{
    Info p(probe);
    return sigfm_match_detail(p.p, enrolled.p, raw, scale);
}

int main()
{
    const int F = 6;
    std::vector<cv::Mat> field;
    std::vector<cv::Mat> enrolled_img;
    for (int i = 0; i < F; i++) {
        field.push_back(synth::fingerprint(240, 100 + i));
        enrolled_img.push_back(synth::touch(field[i], 0, 1.0, 0, 0, 1000 + i));
    }
    std::vector<Info*> enrolled;
    for (auto& e : enrolled_img)
        enrolled.push_back(new Info(e));

    printf("feature extraction:\n");
    {
        int kp = sigfm_keypoints_count(enrolled[0]->p);
        CHECK(kp >= 50, "a ridged 108x88 touch yields enough keypoints (%d)", kp);
        cv::Mat blank(88, 108, CV_8U, cv::Scalar(128));
        Info b(blank);
        CHECK(sigfm_keypoints_count(b.p) == 0, "a blank frame yields no keypoints");
        CHECK(sigfm_match_score(b.p, enrolled[0]->p) == 0 &&
                  sigfm_match_score(enrolled[0]->p, b.p) == 0,
              "matching against a blank frame scores 0 (no crash)");
        Info again(enrolled_img[0]);
        int s1 = score(synth::touch(field[0], 7, 1.0, 3, -2, 5), *enrolled[0]);
        int s2 = sigfm_match_score(Info(synth::touch(field[0], 7, 1.0, 3, -2, 5)).p, again.p);
        CHECK(s1 == s2, "deterministic: same input, same score (%d, %d)", s1, s2);
    }

    printf("same finger, different placement (rotation, shift, skin stretch):\n");
    std::vector<int> gen;
    for (int i = 0; i < F; i++)
        for (int k = 0; k < 6; k++) {
            cv::RNG r(7 * i + k);
            double deg = r.uniform(-20., 20.), sc = r.uniform(0.95, 1.05);
            double dx = r.uniform(-10., 10.), dy = r.uniform(-8., 8.);
            gen.push_back(score(synth::touch(field[i], deg, sc, dx, dy, 2000 + 10 * i + k),
                                *enrolled[i]));
        }
    std::sort(gen.begin(), gen.end());
    CHECK(gen.front() >= THRESHOLD, "all %zu genuine touches match (lowest %d)",
          gen.size(), gen.front());
    CHECK(gen[gen.size() / 2] >= 4 * THRESHOLD, "with margin (median %d)",
          gen[gen.size() / 2]);

    printf("different fingers:\n");
    std::vector<int> imp;
    for (int i = 0; i < F; i++)
        for (int j = 0; j < F; j++)
            if (i != j) {
                cv::RNG r(31 * i + j);
                imp.push_back(score(synth::touch(field[j], r.uniform(-20., 20.), 1.0,
                                                 r.uniform(-10., 10.), r.uniform(-8., 8.),
                                                 3000 + 10 * i + j),
                                    *enrolled[i]));
            }
    std::sort(imp.begin(), imp.end());
    CHECK(imp.back() < THRESHOLD, "none of %zu impostor touches match (highest %d)",
          imp.size(), imp.back());

    printf("zoom check (a real finger never changes size on the sensor):\n");
    for (double zoom : {1.30, 0.77, 1.5}) {
        int raw = 0; double scale = 0;
        int s = score(synth::touch(field[1], 0, zoom, 0, 0, 4000), *enrolled[1], &raw, &scale);
        CHECK(s == 0 && raw >= THRESHOLD,
              "zoom %.2f rejected even though %d points line up (fit scale %.2f)",
              zoom, raw, scale);
    }
    {
        int raw = 0; double scale = 0;
        int s = score(synth::touch(field[1], 0, 1.07, 0, 0, 4001), *enrolled[1], &raw, &scale);
        CHECK(s >= THRESHOLD && s == raw, "zoom 1.07 (pressure-like) still matches (%d)", s);
        CHECK(std::abs(scale - 1 / 1.07) < 0.03, "reported fit scale %.3f ~ 1/1.07", scale);
    }
    {
        int raw = -1; double scale = -1;
        cv::Mat blank(88, 108, CV_8U, cv::Scalar(128));
        int s = score(blank, *enrolled[1], &raw, &scale);
        CHECK(s == 0 && raw == 0 && scale == 0, "no fit: inliers and scale reported as 0");
    }

    for (auto* e : enrolled)
        delete e;
    printf("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
           failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
